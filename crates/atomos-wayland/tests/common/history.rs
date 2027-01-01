// SPDX-License-Identifier: Apache-2.0

//! What the tests of the clipboard history share: the history's
//! data-control manager and device, a public neighbour with the keyboard's
//! focus that copies, and the history's own sources.

use atomos_wayland::access::Access;
use atomos_wayland::data_control::DATA_CONTROL_VERSION;
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::ExtDataControlDeviceV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1::ExtDataControlSourceV1;
use atomos_wayland_protocols::role::ShellRole;
use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_data_source::{self, WlDataSource};

use super::client::Event;
use super::transfer::Devices;
use super::{Seated, World};

/// The type the tests copy.
pub(crate) const TEXT: &str = "text/plain;charset=utf-8";

/// The clipboard history's manager and its device of the seat.
pub(crate) struct History {
    pub(crate) manager: ExtDataControlManagerV1,
    pub(crate) device: ExtDataControlDeviceV1,
}

/// A display whose own client is the clipboard history, its device made,
/// and what it heard of that taken; and a public neighbour with the
/// keyboard's focus and its devices of both selections.
pub(crate) fn history_and_copier() -> (World, History, Seated, Devices) {
    let mut world = World::<Harness>::served_as(Access::Shell(ShellRole::ClipboardHistory));
    let manager: ExtDataControlManagerV1 = world.bind(DATA_CONTROL_VERSION);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    world.pump();
    let mut copier = world.seated_neighbour();
    let devices = world.neighbour_devices(&mut copier);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&copier.surface_on_server));
    let _ = world.neighbour_heard(&mut copier.neighbour);
    (world, History { manager, device }, copier, devices)
}

/// A clipboard source of the copier's offering `types`, made the
/// selection for an input of its own.
pub(crate) fn neighbour_copied(
    world: &mut World,
    copier: &mut Seated,
    devices: &Devices,
    types: &[&str],
) -> WlDataSource {
    neighbour_copied_hearing(world, copier, devices, types).0
}

/// [`neighbour_copied`], and what the copier heard of it: the copier has the focus,
/// so it is offered its own selection.
pub(crate) fn neighbour_copied_hearing(
    world: &mut World,
    copier: &mut Seated,
    devices: &Devices,
    types: &[&str],
) -> (WlDataSource, Vec<Event>) {
    let source = devices
        .manager
        .create_data_source(&copier.neighbour.queue(), ());
    for mime_type in types {
        source.offer((*mime_type).to_owned());
    }
    devices.device.set_selection(Some(&source), world.input());
    let heard = world.neighbour_heard(&mut copier.neighbour);
    (source, heard)
}

/// Whether the clipboard source `source` was told `cancelled` among
/// `events`.
pub(crate) fn cancelled(events: &[Event], source: &ObjectId) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            Event::DataSource(id, wl_data_source::Event::Cancelled) if id == source
        )
    })
}

/// A data-control source of the history's offering [`TEXT`].
pub(crate) fn control_source(world: &mut World, history: &History) -> ExtDataControlSourceV1 {
    let source = history.manager.create_data_source(&world.queue(), ());
    source.offer(super::wire(TEXT));
    source
}
