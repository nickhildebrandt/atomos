// SPDX-License-Identifier: Apache-2.0

//! `wl_data_device_manager`, `wl_data_source` and `wl_data_device` over the
//! wire: the global a client asks for before anything else, what a source
//! offers and the actions it takes, each refusal the protocol names, and
//! the requests a device takes before there is a seat to carry them out.

mod common;

use atomos_wayland::data_device::{DATA_DEVICE_MANAGER_VERSION, DataDeviceData, DataSourceData};
use atomos_wayland::quota;
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};
use wayland_client::protocol::wl_data_source::WlDataSource;
use wayland_server::Resource;

use common::World;
use common::server::Quiet;

/// `wl_data_source.error`'s codes, as wayland.xml numbers them.
const INVALID_ACTION_MASK: u32 = 0;
const INVALID_SOURCE: u32 = 1;

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// The data the server keeps for the client's `source`.
fn kept(
    world: &World,
    source: &WlDataSource,
) -> (
    Vec<String>,
    Option<atomos_wayland_protocols::wayland::server::wl_data_device_manager::DndAction>,
) {
    let source: atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource =
        world.on_server(source);
    let data = source
        .data::<DataSourceData>()
        .expect("a source of the crate's");
    (data.mime_types(), data.actions())
}

#[test]
fn the_manager_is_offered_at_the_version_served() {
    let mut world = World::new();
    let offered = world
        .heard
        .globals
        .iter()
        .find(|global| global.interface == "wl_data_device_manager")
        .map(|global| global.version);
    assert_eq!(offered, Some(DATA_DEVICE_MANAGER_VERSION));
    let _manager: WlDataDeviceManager = world.bind(DATA_DEVICE_MANAGER_VERSION);
    assert_ne!(
        world.server.data_device.global(),
        world.server.compositor.compositor_global()
    );
    world.assert_served();
}

#[test]
fn a_released_manager_is_forgotten_and_what_it_made_lives_on() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(DATA_DEVICE_MANAGER_VERSION);
    let source = manager.create_data_source(&world.queue(), ());
    manager.release();
    world.pump();
    source.offer("text/plain".to_owned());
    world.pump();
    assert_eq!(kept(&world, &source).0, ["text/plain"]);
    world.assert_served();
}

#[test]
fn a_source_keeps_each_mime_type_offered_once() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    source.offer("text/plain;charset=utf-8".to_owned());
    source.offer("text/plain".to_owned());
    let longest = format!("{}/{}", "a".repeat(127), "b".repeat(127));
    source.offer(longest.clone());
    // Longer than any type can be: not kept.
    source.offer(format!("{longest}c"));
    world.pump();
    assert_eq!(
        kept(&world, &source),
        (
            vec![
                "text/plain".to_owned(),
                "text/plain;charset=utf-8".to_owned(),
                longest
            ],
            None
        )
    );
    source.destroy();
    world.assert_served();
}

#[test]
fn a_source_offering_past_the_bound_ends_the_client_with_no_memory() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    for number in 0..quota::MIME_TYPES {
        source.offer(format!("application/x-{number}"));
    }
    world.assert_served();
    // One already offered is no more.
    source.offer("application/x-0".to_owned());
    world.assert_served();
    source.offer("application/x-one-more".to_owned());
    assert_eq!(
        world.assert_refused("wl_display", NO_MEMORY),
        "a data source may offer 64 mime types"
    );
}

#[test]
fn a_source_keeps_its_actions() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Copy | DndAction::Move);
    world.pump();
    assert_eq!(
        kept(&world, &source).1,
        Some(
            atomos_wayland_protocols::wayland::server::wl_data_device_manager::DndAction::COPY
                | atomos_wayland_protocols::wayland::server::wl_data_device_manager::DndAction::MOVE
        )
    );
    world.assert_served();
}

#[test]
fn actions_set_twice_are_invalid_action_mask() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Copy);
    source.set_actions(DndAction::Ask);
    assert_eq!(
        world.assert_refused("wl_data_source", INVALID_ACTION_MASK),
        "a data source's actions are set once"
    );
}

#[test]
fn an_action_outside_the_protocol_s_is_invalid_action_mask() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::from_bits_retain(1 | 8));
    assert_eq!(
        world.assert_refused("wl_data_source", INVALID_ACTION_MASK),
        "0x9 holds an action that is none of the protocol's"
    );
}

#[test]
fn a_device_is_made_for_its_seat_and_asks_for_the_selection() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let source = manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    world.pump();
    let held: atomos_wayland_protocols::wayland::server::wl_data_device::WlDataDevice =
        world.on_server(&device);
    let seat: atomos_wayland_protocols::wayland::server::wl_seat::WlSeat =
        world.on_server(&world.seat);
    assert_eq!(
        held.data::<DataDeviceData>()
            .expect("a device's data")
            .seat(),
        &seat
    );
    device.set_selection(Some(&source), 7);
    device.set_selection(None, 8);
    world.pump();
    assert_eq!(
        world.server.selections,
        [Some(world.on_server(&source)), None]
    );
    world.assert_served();
}

#[test]
fn a_drag_and_drop_source_made_the_selection_is_invalid_source() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let source = manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Copy);
    device.set_selection(Some(&source), 1);
    assert_eq!(
        world.assert_refused("wl_data_source", INVALID_SOURCE),
        "a drag-and-drop source is no selection"
    );
    assert_eq!(world.server.selections.len(), 0);
}

#[test]
fn a_drag_and_a_release_are_taken_and_begin_nothing() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let source = manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Move);
    let origin = world.surface();
    let icon = world.surface();
    device.start_drag(Some(&source), &origin, Some(&icon), 3);
    device.start_drag(None, &origin, None, 4);
    device.release();
    world.pump();
    assert_eq!(world.server.selections.len(), 0);
    world.assert_served();
}

#[test]
fn a_compositor_with_the_default_handler_takes_a_selection() {
    let mut world = World::<Quiet>::served();
    let manager: WlDataDeviceManager = world.bind(3);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let source = manager.create_data_source(&world.queue(), ());
    device.set_selection(Some(&source), 1);
    world.assert_served();
}
