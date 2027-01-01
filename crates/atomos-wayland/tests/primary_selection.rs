// SPDX-License-Identifier: Apache-2.0

//! `zwp_primary_selection_device_manager_v1` and its source, device and
//! offer over the wire: the primary selection, served by the same
//! implementation as the clipboard -- offered to the client with the
//! keyboard's focus alone, set by it alone for its own input, its data
//! passed by the receiver's descriptor once and never kept (rules R22.37;
//! the oracle is primary-selection-unstable-v1.xml's text).

mod common;

use std::os::fd::AsFd as _;

use atomos_wayland::primary_selection::{PRIMARY_SELECTION_VERSION, PrimarySourceData};
use atomos_wayland::quota;
use atomos_wayland::selection::{Kind, SECRET_KEPT_US};
use atomos_wayland_harness::{Field, Grants, Harness};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_source_v1::{
    self, ZwpPrimarySelectionSourceV1,
};
use atomos_wayland_protocols::selection::SECRET_MARK;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;

use common::World;
use common::transfer::{
    Devices, Selected, offered_types, partitions, pipe, primary_selection_of,
    primary_source_events, read_all, selection_of, serial, transfer_events, write_and_close,
};

/// `wl_display.error`'s `invalid_method` and `no_memory`.
const INVALID_METHOD: u32 = 1;
const NO_MEMORY: u32 = 2;

/// A primary selection source of the world's client offering
/// `text/plain;charset=utf-8`, made the primary selection for an input of
/// its own.
fn selected(world: &mut World, devices: &Devices) -> ZwpPrimarySelectionSourceV1 {
    let source = devices.primary_manager.create_source(&world.queue(), ());
    source.offer(common::wire("text/plain;charset=utf-8"));
    devices.primary.set_selection(Some(&source), world.input());
    world.pump();
    source
}

/// A primary selection source of the world's own client offering
/// `text/plain;charset=utf-8`, and the secret's mark where `marked`, made
/// the primary selection for an input of its own.
fn selected_marked(
    world: &mut World,
    devices: &Devices,
    marked: bool,
) -> ZwpPrimarySelectionSourceV1 {
    let source = devices.primary_manager.create_source(&world.queue(), ());
    source.offer(common::wire("text/plain;charset=utf-8"));
    if marked {
        source.offer(common::wire(SECRET_MARK));
    }
    devices.primary.set_selection(Some(&source), world.input());
    world.pump();
    source
}

/// What the neighbour `theirs`, given the focus, is told the primary
/// selection is on its device `devices`.
fn told_to(
    world: &mut World,
    theirs: &mut common::Seated,
    devices: &Devices,
) -> Option<Selected<ZwpPrimarySelectionOfferV1>> {
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    primary_selection_of(&heard, &devices.primary)
}

/// Verifies: R22.37. Technique: partition, state-transition. Oracle:
/// specification (D-20261227-2253-3: "a shown password's selection is not
/// pasted by the middle button elsewhere").
///
/// Text selected in a sensitive field is the primary selection of the
/// client that selected it alone: another client given the focus is told
/// there is none, and the selecting client, given it back, is offered it.
/// An offer another client held from before the same source was set again
/// from a sensitive field reads nothing, and is no read withheld but an
/// inert one. The rule is the primary selection's on the second ground
/// alone: a copy from the same field to the clipboard, and a primary
/// selection marked by its source alone, are offered to the other client
/// (the controls).
#[test]
fn a_primary_selection_from_a_sensitive_field_is_offered_to_its_own_client_alone() {
    let mut world = World::new();
    let ours = world.devices();
    let ours_on_server = world.focus_ours();
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    world.server.field = Field::Sensitive;
    let _selected = selected(&mut world, &ours);
    let copy = ours.manager.create_data_source(&world.queue(), ());
    copy.offer("text/plain".to_owned());
    ours.device.set_selection(Some(&copy), world.input());
    world.pump();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    assert_eq!(
        primary_selection_of(&heard, &their_devices.primary),
        Some(Selected::Nothing)
    );
    assert!(
        selection_of(&heard, &their_devices.device)
            .and_then(Selected::offer)
            .is_some(),
        "the clipboard's copy is offered"
    );
    let _ = world.heard();
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    assert!(
        primary_selection_of(&world.heard(), &ours.primary)
            .and_then(Selected::offer)
            .is_some(),
        "its own client is offered it"
    );
    // An offer held from before reads nothing once the source is set again
    // from a sensitive field.
    world.server.field = Field::Plain;
    let source = selected(&mut world, &ours);
    let held = told_to(&mut world, &mut theirs, &their_devices)
        .and_then(Selected::offer)
        .expect("a plain selection offered");
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    world.server.field = Field::Sensitive;
    ours.primary.set_selection(Some(&source), world.input());
    world.pump();
    assert_eq!(
        told_to(&mut world, &mut theirs, &their_devices),
        Some(Selected::Nothing)
    );
    let (reader, writer) = pipe();
    held.receive(common::wire("text/plain;charset=utf-8"), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    assert!(primary_source_events(world.heard(), &source.id()).is_empty());
    assert_eq!(read_all(reader), b"");
    assert_eq!(world.server.secrets_withheld, [], "inert, not withheld");
    // Marked by its source alone: offered as any other.
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    world.server.field = Field::Plain;
    let _marked = selected_marked(&mut world, &ours, true);
    assert!(
        told_to(&mut world, &mut theirs, &their_devices)
            .and_then(Selected::offer)
            .is_some()
    );
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: boundary, partition. Oracle:
/// specification (D-20261227-2253-3: "the system clears them after two
/// minutes").
///
/// A primary selection marked sensitive, on either ground -- its source
/// offers the mark, or it was selected in a sensitive field --, ends as
/// the clipboard's does: unset [`SECRET_KEPT_US`] after it was made, not a
/// microsecond before, its source told `cancelled` and the client with the
/// focus told there is none.
#[test]
fn a_secret_primary_selection_is_unset_two_minutes_after_it_was_made() {
    for (marked, field) in [(true, Field::Plain), (false, Field::Sensitive)] {
        let mut world = World::new();
        let ours = world.devices();
        let _focused = world.focus_ours();
        world.server.field = field;
        world.server.now_us = 3_000_000;
        let source = selected_marked(&mut world, &ours, marked);
        let end_us = 3_000_000 + SECRET_KEPT_US;
        assert_eq!(world.server.seat.secret_deadline(), Some(end_us));
        let _ = world.heard();
        assert_eq!(world.server.seat.end_secrets(end_us - 1), []);
        assert_eq!(world.server.seat.end_secrets(end_us), [Kind::Primary]);
        let heard = world.heard();
        assert_eq!(
            primary_selection_of(&heard, &ours.primary),
            Some(Selected::Nothing),
            "{field:?}"
        );
        assert!(matches!(
            &primary_source_events(heard, &source.id())[..],
            [zwp_primary_selection_source_v1::Event::Cancelled]
        ));
        world.assert_served();
    }
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3) and the protocols' text: a selection cleared to
/// none, or whose source is destroyed, is no selection.
///
/// A selection set from a sensitive field that ends before its time --
/// the field's client clears it, or closes and its source goes -- leaves
/// no end behind: no deadline, and nothing to unset at the time it would
/// have ended, on either selection. Were one left, the compositor's loop
/// would wake for a time already past at every turn.
#[test]
fn a_secret_from_a_sensitive_field_cleared_or_gone_leaves_no_end_behind() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    world.server.field = Field::Sensitive;
    world.server.now_us = 1_000_000;
    // Cleared to none from the field.
    let _selected = selected(&mut world, &ours);
    let copy = ours.manager.create_data_source(&world.queue(), ());
    copy.offer("text/plain".to_owned());
    ours.device.set_selection(Some(&copy), world.input());
    world.pump();
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(1_000_000 + SECRET_KEPT_US)
    );
    ours.primary.set_selection(None, world.input());
    ours.device.set_selection(None, world.input());
    world.pump();
    assert_eq!(world.server.seat.secret_deadline(), None);
    assert_eq!(world.server.seat.end_secrets(i64::MAX), []);
    // Gone with its source.
    let selected = selected(&mut world, &ours);
    let copy = ours.manager.create_data_source(&world.queue(), ());
    copy.offer("text/plain".to_owned());
    ours.device.set_selection(Some(&copy), world.input());
    world.pump();
    assert!(world.server.seat.secret_deadline().is_some());
    selected.destroy();
    copy.destroy();
    world.pump();
    assert_eq!(world.server.seat.secret_deadline(), None);
    assert_eq!(world.server.seat.end_secrets(i64::MAX), []);
    world.assert_served();
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
#[test]
fn the_manager_is_offered_to_every_client_at_its_one_version() {
    let mut world = World::new();
    let offered = world
        .heard
        .globals
        .iter()
        .find(|global| global.interface == "zwp_primary_selection_device_manager_v1")
        .map(|global| global.version);
    assert_eq!(offered, Some(PRIMARY_SELECTION_VERSION));
    let manager: ZwpPrimarySelectionDeviceManagerV1 = world.bind(PRIMARY_SELECTION_VERSION);
    assert_ne!(
        world.server.primary_selection.global(),
        world.server.data_device.global()
    );
    let source = manager.create_source(&world.queue(), ());
    source.offer(common::wire("text/plain"));
    source.offer(common::wire("text/plain"));
    manager.destroy();
    world.pump();
    let held: atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_source_v1::ZwpPrimarySelectionSourceV1 =
        world.on_server(&source);
    assert_eq!(
        held.data::<PrimarySourceData>()
            .expect("a source of the crate's")
            .mime_types(),
        ["text/plain"]
    );
    world.assert_served();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The primary selection is offered to the client the focus moves to, and
/// what the source writes to the receiver's descriptor is what the
/// receiver reads -- one `send` for one `receive`; a client without the
/// focus hears nothing of it.
#[test]
fn the_focused_client_is_offered_the_primary_selection_and_reads_it_from_the_source() {
    let mut world = World::new();
    let ours = world.devices();
    let _ = world.focus_ours();
    let source = selected(&mut world, &ours);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let mut bystander = world.seated_neighbour();
    let _bystander_devices = world.neighbour_devices(&mut bystander);
    let _ = world.heard();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = primary_selection_of(&heard, &their_devices.primary)
        .and_then(Selected::offer)
        .expect("the primary selection offered");
    assert_eq!(
        offered_types(&heard, &offer.id()),
        ["text/plain;charset=utf-8"]
    );
    let (reader, writer) = pipe();
    offer.receive(common::wire("text/plain;charset=utf-8"), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    let mut sends = primary_source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "{sends:?}");
    let Some(zwp_primary_selection_source_v1::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the source was asked to send");
    };
    assert_eq!(mime_type, "text/plain;charset=utf-8");
    write_and_close(fd, "middle-click text".as_bytes());
    assert_eq!(read_all(reader), b"middle-click text");
    assert_eq!(
        transfer_events(&world.neighbour_heard(&mut bystander.neighbour)),
        0
    );
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The offer "is valid until a new offer or NULL is received or until the
/// client loses keyboard focus": after either, a `receive` asks nothing of
/// the source. A new selection cancels the old source; the source gone,
/// the client with the focus is told there is none.
#[test]
fn the_primary_selection_is_replaced_cancelled_and_gone_as_the_protocol_says() {
    let mut world = World::new();
    let ours = world.devices();
    let _ = world.focus_ours();
    let first = selected(&mut world, &ours);
    let heard = world.heard();
    let stale = primary_selection_of(&heard, &ours.primary)
        .and_then(Selected::offer)
        .expect("offered to its own client, which has the focus");
    let second = selected(&mut world, &ours);
    let heard = world.heard();
    assert!(
        primary_selection_of(&heard, &ours.primary)
            .and_then(Selected::offer)
            .is_some()
    );
    assert!(matches!(
        &primary_source_events(heard, &first.id())[..],
        [zwp_primary_selection_source_v1::Event::Cancelled]
    ));
    // The old offer asks nothing of the new source, nor of the old.
    let (reader, writer) = pipe();
    stale.receive(common::wire("text/plain;charset=utf-8"), writer.as_fd());
    drop(writer);
    let heard = world.heard();
    assert_eq!(transfer_events(&heard), 0, "{heard:?}");
    assert_eq!(read_all(reader), b"");
    second.destroy();
    assert_eq!(
        primary_selection_of(&world.heard(), &ours.primary),
        Some(Selected::Nothing)
    );
}

/// Verifies: R22.37. Technique: decision-table. Oracle: specification.
///
/// As the clipboard's: set only where the compositor grants the serial as
/// the focused client's own input, a source refused told `cancelled`; the
/// compositor is asked with the client and its serial.
#[test]
fn the_primary_selection_is_set_only_for_the_focused_client_s_granted_input() {
    let mut world = World::new();
    let ours = world.devices();
    let source = ours.primary_manager.create_source(&world.queue(), ());
    // Without the focus: refused, the source told so.
    ours.primary.set_selection(Some(&source), world.input());
    let heard = world.heard();
    assert_eq!(primary_selection_of(&heard, &ours.primary), None);
    assert!(matches!(
        &primary_source_events(heard, &source.id())[..],
        [zwp_primary_selection_source_v1::Event::Cancelled]
    ));
    let _ = world.focus_ours();
    world.server.grants = Grants::Nothing;
    let refused = world.input();
    ours.primary.set_selection(Some(&source), refused);
    let heard = world.heard();
    assert_eq!(primary_selection_of(&heard, &ours.primary), None);
    assert!(matches!(
        &primary_source_events(heard, &source.id())[..],
        [zwp_primary_selection_source_v1::Event::Cancelled]
    ));
    assert_eq!(
        world.server.selection_grants.borrow().last(),
        Some(&(world.client.id(), serial(refused)))
    );
    world.server.grants = Grants::Input;
    ours.primary.set_selection(Some(&source), world.input());
    assert!(
        primary_selection_of(&world.heard(), &ours.primary)
            .and_then(Selected::offer)
            .is_some()
    );
    ours.primary.destroy();
    ours.primary_manager.destroy();
    world.assert_served();
}

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
///
/// The bounds of the clipboard's sources hold for the primary selection's,
/// from one place: 255 bytes kept, 256 malformed.
#[test]
fn a_primary_source_s_mime_type_past_the_longest_type_ends_the_client() {
    let mut world = World::new();
    let manager: ZwpPrimarySelectionDeviceManagerV1 = world.bind(PRIMARY_SELECTION_VERSION);
    let source = manager.create_source(&world.queue(), ());
    let longest = format!("{}/{}", "a".repeat(127), "b".repeat(127));
    source.offer(common::wire(&longest));
    world.assert_served();
    source.offer(common::wire(&format!("{longest}c")));
    assert_eq!(
        world.assert_refused("wl_display", INVALID_METHOD),
        "a mime type of 256 bytes is longer than any type, 255 at the most"
    );
}

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
#[test]
fn a_primary_source_offering_past_the_count_ends_the_client_with_no_memory() {
    let mut world = World::new();
    let manager: ZwpPrimarySelectionDeviceManagerV1 = world.bind(PRIMARY_SELECTION_VERSION);
    let source = manager.create_source(&world.queue(), ());
    for number in 0..=quota::MIME_TYPES {
        source.offer(common::wire(&format!("application/x-{number}")));
    }
    assert_eq!(
        world.assert_refused("wl_display", NO_MEMORY),
        "a data source may offer 64 mime types"
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// `set_selection` with no source, for the client's own input, clears the
/// primary selection: the client with the focus is told there is none, and
/// the source that was the selection is cancelled.
#[test]
fn the_primary_selection_cleared_for_an_input_is_told_as_none() {
    let mut world = World::new();
    let ours = world.devices();
    let _ = world.focus_ours();
    let source = selected(&mut world, &ours);
    let _ = world.heard();
    ours.primary.set_selection(None, world.input());
    let heard = world.heard();
    assert!(
        matches!(
            primary_selection_of(&heard, &ours.primary),
            Some(Selected::Nothing)
        ),
        "{heard:?}"
    );
    assert!(
        matches!(
            &primary_source_events(heard, &source.id())[..],
            [zwp_primary_selection_source_v1::Event::Cancelled]
        ),
        "the source that was the selection is cancelled"
    );
    world.assert_served();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// An offer of the primary selection let go asks nothing of its source:
/// its destructor is served, the source is sent nothing, and the selection
/// it offered is still offered anew on the next focus.
#[test]
fn a_primary_offer_let_go_asks_nothing_of_its_source() {
    let mut world = World::new();
    let ours = world.devices();
    let _ = world.focus_ours();
    let source = selected(&mut world, &ours);
    let heard = world.heard();
    let offer = primary_selection_of(&heard, &ours.primary)
        .and_then(Selected::offer)
        .expect("offered to its own client, which has the focus");
    offer.destroy();
    world.assert_served();
    assert!(primary_source_events(world.heard(), &source.id()).is_empty());
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    assert!(
        primary_selection_of(&heard, &their_devices.primary)
            .and_then(Selected::offer)
            .is_some(),
        "{heard:?}"
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// "Across keyboard focus changes, previously focused clients will receive
/// ... a NULL `wp_primary_selection_offer`": the client the focus leaves --
/// for another client's surface, or for none -- is told its primary
/// selection is none, and its clipboard, which `wl_data_device` leaves
/// alone, hears nothing.
#[test]
fn the_client_the_focus_leaves_is_told_its_primary_selection_is_none() {
    for to_another in [true, false] {
        let mut world = World::new();
        let ours = world.devices();
        let _ = world.focus_ours();
        let _source = selected(&mut world, &ours);
        let heard = world.heard();
        assert!(
            primary_selection_of(&heard, &ours.primary)
                .and_then(Selected::offer)
                .is_some(),
            "{heard:?}"
        );
        let mut theirs = world.seated_neighbour();
        let _their_devices = world.neighbour_devices(&mut theirs);
        let _ = world.heard();
        let surface = to_another.then(|| theirs.surface_on_server.clone());
        world.server.seat.set_keyboard_focus(surface.as_ref());
        let heard = world.heard();
        assert_eq!(
            primary_selection_of(&heard, &ours.primary),
            Some(Selected::Nothing),
            "to another client: {to_another}; {heard:?}"
        );
        assert_eq!(
            common::transfer::selection_of(&heard, &ours.device),
            None,
            "{heard:?}"
        );
    }
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// The accesses, for the primary selection as for the clipboard: the lock
/// screen is never offered it nor sets it (decision 0303, item 4), the
/// control; a sandboxed client is offered it, and sets it for the client
/// the focus goes to next, as a public client does.
#[test]
fn the_lock_screen_takes_no_part_in_the_primary_selection_and_a_sandboxed_client_takes_part_as_any()
{
    for (access, takes_part) in partitions() {
        // Offered: another client's selection, the focus come to ours.
        let mut world = World::<Harness>::served_as(access.clone());
        let ours = world.devices();
        let mut selector = world.seated_neighbour();
        let selector_devices = world.neighbour_devices(&mut selector);
        world
            .server
            .seat
            .set_keyboard_focus(Some(&selector.surface_on_server));
        let source = selector_devices
            .primary_manager
            .create_source(&selector.neighbour.queue(), ());
        source.offer(common::wire("text/plain"));
        selector_devices
            .primary
            .set_selection(Some(&source), world.input());
        let _ = world.neighbour_heard(&mut selector.neighbour);
        let _ = world.heard();
        let (_focused, heard) = world.focus_ours_hearing();
        assert_eq!(
            primary_selection_of(&heard, &ours.primary)
                .and_then(Selected::offer)
                .is_some(),
            takes_part,
            "offered, {access:?}: {heard:?}"
        );
        // Set: ours, for its own input with the focus, offered to the
        // client the focus goes to next.
        let _source = selected(&mut world, &ours);
        let _ = world.neighbour_heard(&mut selector.neighbour);
        world
            .server
            .seat
            .set_keyboard_focus(Some(&selector.surface_on_server));
        let heard = world.neighbour_heard(&mut selector.neighbour);
        let offer = primary_selection_of(&heard, &selector_devices.primary)
            .and_then(Selected::offer)
            .expect("the selection the focus finds");
        assert_eq!(
            offered_types(&heard, &offer.id()),
            if takes_part {
                ["text/plain;charset=utf-8"]
            } else {
                ["text/plain"]
            },
            "set, {access:?}"
        );
    }
}
