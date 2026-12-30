// SPDX-License-Identifier: Apache-2.0

//! The bytes of what a client says that the compositor keeps, over the
//! wire, counted against one bound, `quota::RETAINED_BYTES` (rules R22.33):
//! a region's rectangles, a surface's damage and regions, a window's title
//! and application id, a source's mime types and an activation token's
//! application id. For each kind, a client the bytes take exactly to the
//! bound is served, one byte more ends it alone with `wl_display.no_memory`,
//! and a neighbour goes on; what a store held is given back as it goes.
//!
//! The client is taken near the bound by a charge the test holds on its
//! behalf -- what the kinds not under test would hold --, so that each kind
//! meets the bound itself, at its own exact byte. Where the test is of the
//! client as the compositor serves it -- taken in and dispatched by
//! `atomos_wayland::clients`, its dispatch's budget and its ending said --
//! the world is made so ([`World::through_clients`]).

mod common;

use atomos_wayland::clients::Dropped;
use atomos_wayland::compositor::{self, Damage, Operation};
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland::primary_selection::PRIMARY_SELECTION_VERSION;
use atomos_wayland::quota;
use atomos_wayland::retained::{Charge, EXHAUSTED};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;
use wayland_client::protocol::wl_data_device_manager::WlDataDeviceManager;

use common::{World, wire};

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// The bytes a rectangle of a region holds.
const RECTANGLE: usize = size_of::<(Operation, Rectangle<Logical>)>();

/// The bytes a rectangle of damage holds.
const DAMAGE: usize = size_of::<Damage>();

/// The bytes the string that holds a title, an id or a mime type is
/// charged beside its text.
const STRING: usize = size_of::<WireString>();

/// `world`'s client charged all of its bound but `room` bytes, as if other
/// stores of its held them; the charge is the test's, kept while it lives.
fn short_of_the_bound(world: &World, room: usize) -> Charge {
    world
        .server
        .retained
        .charge(&world.client.id(), quota::RETAINED_BYTES - room)
        .expect("a client that keeps nothing is charged up to its bound")
}

/// `world`'s client ended for what it had the compositor keep, and its
/// neighbour served on.
fn ended_alone(world: &mut World, neighbour: &mut common::Neighbour) {
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    world.assert_neighbour_served(neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_region_s_rectangles_fill_the_bound_to_its_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let _others = short_of_the_bound(&world, 2 * RECTANGLE);
    let region = world.region();
    region.add(0, 0, 1, 1);
    region.subtract(0, 0, 1, 1);
    world.assert_served();
    assert_eq!(
        world.server.retained.held(&world.client.id()),
        quota::RETAINED_BYTES
    );
    region.add(0, 0, 2, 2);
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
///
/// A store whose first bytes would take its client past the bound is
/// never charged: the client is ended alone, as by a store that grew past
/// it; and a charge asked past the bound of a client that keeps nothing
/// leaves it keeping nothing.
#[test]
fn a_store_whose_first_bytes_pass_the_bound_ends_its_client_and_keeps_nothing() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    assert!(
        world
            .server
            .retained
            .charge(&world.client.id(), quota::RETAINED_BYTES + 1)
            .is_none()
    );
    assert_eq!(world.server.retained.held(&world.client.id()), 0);
    let _others = short_of_the_bound(&world, RECTANGLE - 1);
    let region = world.region();
    region.add(0, 0, 1, 1);
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_surface_s_damage_fills_the_bound_to_its_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let _others = short_of_the_bound(&world, 2 * DAMAGE);
    let surface = world.surface();
    surface.damage(0, 0, 1, 1);
    surface.damage_buffer(0, 0, 1, 1);
    world.assert_served();
    surface.damage(1, 1, 1, 1);
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_region_handed_to_a_surface_is_counted_again_as_the_surface_s_copy() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let _others = short_of_the_bound(&world, 2 * RECTANGLE);
    let region = world.region();
    region.add(0, 0, 4, 4);
    let surface = world.surface();
    // The region's rectangle and the surface's pending copy of it.
    surface.set_opaque_region(Some(&region));
    world.assert_served();
    surface.set_input_region(Some(&region));
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_window_s_title_and_application_id_fill_the_bound_to_their_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let window = world.configured_window();
    let _others = short_of_the_bound(&world, 2 * STRING + 10);
    window.toplevel.set_title(wire("a title..."));
    world.assert_served();
    // A title in its place counts as itself alone.
    window.toplevel.set_title(wire("seven.."));
    window.toplevel.set_app_id(wire("app"));
    world.assert_served();
    window.toplevel.set_app_id(wire("apps"));
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_source_s_mime_types_fill_the_bound_to_their_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let manager: WlDataDeviceManager = world.bind(3);
    let _others = short_of_the_bound(&world, 2 * STRING + "text/plain".len() + "a/b".len());
    let source = manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    source.offer("a/b".to_owned());
    // One offered already is kept once, and counted once.
    source.offer("a/b".to_owned());
    world.assert_served();
    source.offer("a/c".to_owned());
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_primary_source_s_mime_types_count_against_the_same_bound() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let manager: ZwpPrimarySelectionDeviceManagerV1 = world.bind(PRIMARY_SELECTION_VERSION);
    let _others = short_of_the_bound(&world, STRING + "text/plain".len());
    let source = manager.create_source(&world.queue(), ());
    source.offer(wire("text/plain"));
    world.assert_served();
    source.offer(wire("a/b"));
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_synchronised_subsurface_s_cached_damage_is_counted_with_its_pending() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    world.assert_served();
    let _others = short_of_the_bound(&world, 3 * DAMAGE);
    child.damage(0, 0, 1, 1);
    child.damage(1, 1, 1, 1);
    // Synchronised, the commit waits in the cache for its parent's.
    child.commit();
    child.damage(2, 2, 1, 1);
    world.assert_served();
    child.damage(3, 3, 1, 1);
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn an_activation_token_s_application_id_fills_the_bound_to_its_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let activation: XdgActivationV1 = world.bind(1);
    let _others = short_of_the_bound(&world, 2 * size_of::<String>() + 8);
    let first = activation.get_activation_token(&world.queue(), ());
    first.set_app_id(wire("de.ts13"));
    let second = activation.get_activation_token(&world.queue(), ());
    second.set_app_id(wire("a"));
    world.assert_served();
    second.set_app_id(wire("ab"));
    ended_alone(&mut world, &mut neighbour);
}

/// Verifies: R22.33. Technique: state transition. Oracle: specification.
#[test]
fn what_a_store_held_is_given_back_as_it_goes_and_a_neighbour_s_bytes_are_its_own() {
    let mut world = World::new();
    let neighbour = world.neighbour();
    let region = world.region();
    region.add(0, 0, 4, 4);
    region.add(4, 4, 4, 4);
    let surface = world.surface();
    surface.damage(0, 0, 1, 1);
    surface.set_opaque_region(Some(&region));
    world.assert_served();
    let id = world.client.id();
    // Two rectangles in the region, one damage, and the region's two
    // rectangles again for the surface's pending state: the state shares
    // the region and is charged as a copy of it, a bound above what is
    // shared.
    assert_eq!(
        world.server.retained.held(&id),
        2 * RECTANGLE + DAMAGE + 2 * RECTANGLE
    );
    assert_eq!(world.server.retained.held(&neighbour.client.id()), 0);
    // The commit moves the damage into the current state, where the
    // compositor may take it, and shares the region there too: the pending
    // state keeps it, as the protocol says, and each state is charged the
    // region as a copy, a bound above what the three share.
    surface.commit();
    world.assert_served();
    let on_server: ServerSurface = world.on_server(&surface);
    let damaged = compositor::with_state(&on_server, |state| state.damage.len())
        .expect("the surface's state");
    assert_eq!(
        world.server.retained.held(&id),
        6 * RECTANGLE + damaged * DAMAGE
    );
    region.destroy();
    surface.destroy();
    world.assert_served();
    assert_eq!(world.server.retained.held(&id), 0);
}

/// Verifies: R22.33, and the diagnostics rule's "a component that fails
/// silently is a defect" (decision 0122). Technique: state transition --
/// served, ended past the bound, its ending said, said once. Oracle:
/// specification (`clients::Dropped::Refused`, `retained::EXHAUSTED`).
#[test]
fn a_client_the_clients_serve_past_the_bound_is_ended_said_once_and_given_back_its_bytes() {
    let mut world = World::through_clients();
    let mut neighbour = world.neighbour();
    let id = world.client.id();
    let others = short_of_the_bound(&world, RECTANGLE);
    let region = world.region();
    region.add(0, 0, 1, 1);
    world.assert_served();
    assert_eq!(world.take_dropped(), []);
    assert_eq!(world.server.retained.held(&id), quota::RETAINED_BYTES);
    region.add(0, 0, 2, 2);
    ended_alone(&mut world, &mut neighbour);
    let own = i32::try_from(std::process::id()).expect("a process id");
    assert_eq!(
        world.take_dropped(),
        [Dropped::Refused {
            pid: Some(own),
            interface: "wl_display".to_owned(),
            code: NO_MEMORY,
            message: EXHAUSTED.to_owned(),
        }]
    );
    // Its region went with it: what is left is the test's own charge.
    assert_eq!(world.server.retained.held(&id), others.bytes());
    world.assert_neighbour_served(&mut neighbour);
    assert_eq!(world.take_dropped(), [], "said once");
    drop(others);
    assert_eq!(world.server.retained.held(&id), 0);
}

/// Verifies: R22.33. Technique: state transition -- holding, hung up.
/// Oracle: specification (every store's charge given back as it goes).
#[test]
fn what_a_client_had_the_compositor_keep_is_given_back_when_it_hangs_up() {
    let mut world = World::through_clients();
    let mut neighbour = world.neighbour();
    let id = world.client.id();
    let region = world.region();
    region.add(0, 0, 4, 4);
    let surface = world.surface();
    surface.damage(0, 0, 1, 1);
    let window = world.configured_window();
    window.toplevel.set_title(wire("a title"));
    world.assert_served();
    assert!(
        world.server.retained.held(&id) >= RECTANGLE + DAMAGE + STRING + "a title".len(),
        "{} held",
        world.server.retained.held(&id)
    );
    world.hang_up();
    world.pump();
    assert_eq!(world.server.retained.held(&id), 0);
    // A hang-up is no refusal: nothing is said of it.
    assert_eq!(world.take_dropped(), []);
    world.assert_neighbour_served(&mut neighbour);
}
