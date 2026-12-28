// SPDX-License-Identifier: Apache-2.0

//! `ext_data_control_manager_v1` and its source, device and offer over the
//! wire: the clipboard history's view of both selections (roadmap
//! M22.161; decision 0303, items 3, 6 and 7; rules R22.37). The world's own
//! client plays the clipboard history's role; the program that copies is a
//! public neighbour with the keyboard's focus. The oracle is
//! ext-data-control-v1.xml's text and decision 0303.

mod common;

use std::os::fd::AsFd as _;

use atomos_wayland::access::Access;
use atomos_wayland::data_control::{ControlSourceData, DATA_CONTROL_VERSION};
use atomos_wayland::quota;
use atomos_wayland::selection::SECRET_MARK;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::{
    self, ExtDataControlDeviceV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1::{
    self, ExtDataControlSourceV1,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_source_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat as ServerSeat;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_data_source::{self, WlDataSource};

use common::client::Event;
use common::server::{Field, ForeignSeat, Grants, Server};
use common::transfer::primary_source_events;
use common::transfer::{
    Devices, Selected, Which, control_source_events, controlled_of, offered_types, pipe,
    primary_selection_of, read_all, selection_of, source_events, transfer_events, write_and_close,
};
use common::{Seated, World};

/// `wl_display.error`'s `no_memory`.
const NO_MEMORY: u32 = 2;
/// `ext_data_control_device_v1.error.used_source`.
const USED_SOURCE: u32 = 1;
/// `ext_data_control_source_v1.error.invalid_offer`.
const INVALID_OFFER: u32 = 1;
/// `wl_display.error.implementation`.
const IMPLEMENTATION: u32 = 3;

/// The type the tests copy.
const TEXT: &str = "text/plain;charset=utf-8";

/// The clipboard history's manager and its device of the seat.
struct History {
    manager: ExtDataControlManagerV1,
    device: ExtDataControlDeviceV1,
}

/// A display whose own client is the clipboard history, its device made,
/// and what it heard of that taken; and a public neighbour with the
/// keyboard's focus and its devices of both selections.
fn history_and_copier() -> (World, History, Seated, Devices) {
    let mut world = World::<Server>::served_as(Access::Shell(ShellRole::ClipboardHistory));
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
fn neighbour_copied(
    world: &mut World,
    copier: &mut Seated,
    devices: &Devices,
    types: &[&str],
) -> WlDataSource {
    neighbour_copied_hearing(world, copier, devices, types).0
}

/// [`neighbour_copied`], and what the copier heard of it: the copier has the focus,
/// so it is offered its own selection.
fn neighbour_copied_hearing(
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
fn cancelled(events: &[Event], source: &ObjectId) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            Event::DataSource(id, wl_data_source::Event::Cancelled) if id == source
        )
    })
}

/// A data-control source of the history's offering [`TEXT`].
fn control_source(world: &mut World, history: &History) -> ExtDataControlSourceV1 {
    let source = history.manager.create_data_source(&world.queue(), ());
    source.offer(common::wire(TEXT));
    source
}

/// Verifies: decision 0303, items 6 and 7; R22.37. Technique:
/// state-transition. Oracle: specification (ext-data-control-v1.xml:
/// "the first selection event is sent upon binding").
///
/// The history is told both selections at once -- none, as nothing was
/// copied -- and then each copy whoever has the focus: an offer of the
/// copier's source with its types, through which it reads what the source
/// writes to its own pipe. A focus that moves tells it nothing.
#[test]
fn the_history_is_told_both_selections_at_once_and_each_copy_whoever_has_the_focus() {
    let mut world = World::<Server>::served_as(Access::Shell(ShellRole::ClipboardHistory));
    let manager: ExtDataControlManagerV1 = world.bind(DATA_CONTROL_VERSION);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let heard = world.heard();
    assert_eq!(
        controlled_of(&heard, &device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    assert_eq!(
        controlled_of(&heard, &device, Which::Primary),
        Some(Selected::Nothing)
    );
    let history = History { manager, device };
    let mut copier = world.seated_neighbour();
    let devices = world.neighbour_devices(&mut copier);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&copier.surface_on_server));
    let source = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let heard = world.heard();
    let offer = controlled_of(&heard, &history.device, Which::Clipboard)
        .and_then(Selected::offer)
        .expect("the copy told to the history");
    assert_eq!(offered_types(&heard, &offer.id()), [TEXT]);
    assert_eq!(controlled_of(&heard, &history.device, Which::Primary), None);
    let (reader, writer) = pipe();
    offer.receive(common::wire(TEXT), writer.as_fd());
    drop(writer);
    world.pump();
    let mut sends = source_events(world.neighbour_heard(&mut copier.neighbour), &source.id());
    assert_eq!(sends.len(), 1, "{sends:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the copier's source was asked to send");
    };
    assert_eq!(mime_type, TEXT);
    write_and_close(fd, b"copied text");
    assert_eq!(read_all(reader), b"copied text");
    // The primary selection, set by the copier, is told as its own.
    let primary = devices
        .primary_manager
        .create_source(&copier.neighbour.queue(), ());
    primary.offer(common::wire(TEXT));
    devices.primary.set_selection(Some(&primary), world.input());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    let heard = world.heard();
    let primary_offer = controlled_of(&heard, &history.device, Which::Primary)
        .and_then(Selected::offer)
        .expect("the primary selection told to the history");
    assert_eq!(
        controlled_of(&heard, &history.device, Which::Clipboard),
        None
    );
    let (reader, writer) = pipe();
    primary_offer.receive(common::wire(TEXT), writer.as_fd());
    drop(writer);
    world.pump();
    let mut sends =
        primary_source_events(world.neighbour_heard(&mut copier.neighbour), &primary.id());
    assert_eq!(sends.len(), 1, "{sends:?}");
    let Some(zwp_primary_selection_source_v1::Event::Send { fd, .. }) = sends.pop() else {
        panic!("the copier's primary source was asked to send");
    };
    write_and_close(fd, b"selected text");
    assert_eq!(read_all(reader), b"selected text");
    // The focus moves away: the history is told nothing anew.
    world.server.seat.set_keyboard_focus(None);
    assert_eq!(transfer_events(&world.heard()), 0);
    world.assert_served();
}

/// Verifies: decision 0303, item 7 (the breaker "a secret is never
/// kept"). Technique: partition, state-transition. Oracle: specification.
///
/// A copy whose source offers the secret's mark, and one made from a
/// sensitive field, are told to the history as none -- yet offered to the
/// client with the focus as any other, so that pasting a password works.
/// A mark offered after the copy was told makes the offer the history
/// holds inert: its `receive` asks nothing of the source.
#[test]
fn a_copy_marked_sensitive_is_told_to_the_history_as_none_and_still_pasted() {
    // Partition 1: the source offers the mark.
    let (mut world, history, mut copier, devices) = history_and_copier();
    let (_source, pasted) =
        neighbour_copied_hearing(&mut world, &mut copier, &devices, &[TEXT, SECRET_MARK]);
    let heard = world.heard();
    assert_eq!(
        controlled_of(&heard, &history.device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    // The client with the focus is offered it, the mark among its types:
    // a password pastes.
    let offer = selection_of(&pasted, &devices.device)
        .and_then(Selected::offer)
        .expect("the focused client offered the marked copy");
    assert_eq!(offered_types(&pasted, &offer.id()), [TEXT, SECRET_MARK]);
    // Partition 2: copied from a sensitive field, no mark.
    let (mut world, history, mut copier, devices) = history_and_copier();
    world.server.field = Field::Sensitive;
    let _ = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let heard = world.heard();
    assert_eq!(
        controlled_of(&heard, &history.device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    // The same source set again from a plain field keeps its mark.
    world.server.field = Field::Plain;
    let source = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    world.server.field = Field::Sensitive;
    devices.device.set_selection(Some(&source), world.input());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    let _ = world.heard();
    world.server.field = Field::Plain;
    devices.device.set_selection(Some(&source), world.input());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    assert_eq!(
        controlled_of(&world.heard(), &history.device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    // A later copy from a plain field is told again.
    let _ = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    assert!(
        controlled_of(&world.heard(), &history.device, Which::Clipboard)
            .and_then(Selected::offer)
            .is_some()
    );
    // Partition 3: the mark offered after the copy was told.
    let (mut world, history, mut copier, devices) = history_and_copier();
    let source = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let offer = controlled_of(&world.heard(), &history.device, Which::Clipboard)
        .and_then(Selected::offer)
        .expect("the plain copy told");
    source.offer(SECRET_MARK.to_owned());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    // Told anew, as none.
    assert_eq!(
        controlled_of(&world.heard(), &history.device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    let (reader, writer) = pipe();
    offer.receive(common::wire(TEXT), writer.as_fd());
    drop(writer);
    world.pump();
    assert_eq!(
        source_events(world.neighbour_heard(&mut copier.neighbour), &source.id()).len(),
        0,
        "the marked source was asked to send"
    );
    assert_eq!(read_all(reader), b"");
    // The primary selection's source likewise.
    let primary = devices
        .primary_manager
        .create_source(&copier.neighbour.queue(), ());
    primary.offer(common::wire(TEXT));
    devices.primary.set_selection(Some(&primary), world.input());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    assert!(
        controlled_of(&world.heard(), &history.device, Which::Primary)
            .and_then(Selected::offer)
            .is_some()
    );
    primary.offer(common::wire(SECRET_MARK));
    let _ = world.neighbour_heard(&mut copier.neighbour);
    assert_eq!(
        controlled_of(&world.heard(), &history.device, Which::Primary),
        Some(Selected::Nothing)
    );
    world.assert_served();
}

/// Verifies: R22.37; decision 0303, item 3; the clipboard history's
/// "Enter pastes by setting the selection back" (M22.161). Technique:
/// state-transition. Oracle: specification.
///
/// The history sets the clipboard with no serial: the copier's source is
/// told `cancelled`, the client with the focus is offered the history's
/// source and reads from it through its own pipe; the same for the
/// primary selection. The history's source gone, the focused client is
/// told there is none.
#[test]
fn the_history_sets_either_selection_and_the_focused_client_reads_it() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let replaced = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let _ = world.heard();
    let source = control_source(&mut world, &history);
    history.device.set_selection(Some(&source));
    world.pump();
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert!(cancelled(&pasted, &replaced.id()), "{pasted:?}");
    let offer = selection_of(&pasted, &devices.device)
        .and_then(Selected::offer)
        .expect("the history's selection offered");
    assert_eq!(offered_types(&pasted, &offer.id()), [TEXT]);
    let (reader, writer) = pipe();
    offer.receive(TEXT.to_owned(), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut copier.neighbour);
    let mut sends = control_source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "{sends:?}");
    let Some(ext_data_control_source_v1::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the history's source was asked to send");
    };
    assert_eq!(String::from(mime_type), TEXT);
    write_and_close(fd, b"from the history");
    assert_eq!(read_all(reader), b"from the history");
    // The primary selection likewise.
    let primary = control_source(&mut world, &history);
    history.device.set_primary_selection(Some(&primary));
    world.pump();
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert!(
        primary_selection_of(&pasted, &devices.primary)
            .and_then(Selected::offer)
            .is_some(),
        "{pasted:?}"
    );
    // The copier's own primary copy replaces it: the history's source is
    // told `cancelled`.
    let theirs = devices
        .primary_manager
        .create_source(&copier.neighbour.queue(), ());
    theirs.offer(common::wire(TEXT));
    devices.primary.set_selection(Some(&theirs), world.input());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    let events = control_source_events(world.heard(), &primary.id());
    assert!(
        matches!(
            events.as_slice(),
            [ext_data_control_source_v1::Event::Cancelled]
        ),
        "{events:?}"
    );
    // The history's clipboard source gone: none.
    source.destroy();
    world.pump();
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert_eq!(
        selection_of(&pasted, &devices.device),
        Some(Selected::Nothing)
    );
    world.assert_served();
}

/// Verifies: decision 0303, item 7. Technique: state-transition.
/// Oracle: specification (ext-data-control-v1.xml: an offer's `destroy`
/// "destroys the offer"; a source "may be destroyed at any time").
///
/// The history lets go of the offer it was told; the copy is replaced;
/// the mark the replaced source offers then tells the history nothing,
/// as that source is the selection no more. A source of the history's
/// that was never set goes, and nothing is told of it.
#[test]
fn a_mark_a_replaced_source_offers_and_what_the_history_lets_go_tell_nothing() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let replaced = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let offer = controlled_of(&world.heard(), &history.device, Which::Clipboard)
        .and_then(Selected::offer)
        .expect("the copy told");
    offer.destroy();
    world.pump();
    let _ = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    assert!(
        controlled_of(&world.heard(), &history.device, Which::Clipboard)
            .and_then(Selected::offer)
            .is_some()
    );
    replaced.offer(SECRET_MARK.to_owned());
    let _ = world.neighbour_heard(&mut copier.neighbour);
    assert_eq!(transfer_events(&world.heard()), 0);
    // A source of the history's, never set, gone.
    let unset = control_source(&mut world, &history);
    unset.destroy();
    world.pump();
    assert_eq!(transfer_events(&world.heard()), 0);
    assert_eq!(
        transfer_events(&world.neighbour_heard(&mut copier.neighbour)),
        0
    );
    world.assert_served();
}

/// Verifies: decision 0303, item 3. Technique: state-transition.
/// Oracle: specification.
///
/// While the compositor grants the history nothing, its request to set
/// no selection sets nothing and tells nothing: there is no source to
/// cancel, and the copier keeps its copy.
#[test]
fn no_selection_the_history_asks_for_while_refused_sets_nothing() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let kept = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let _ = world.heard();
    world.server.grants_control = Grants::Nothing;
    history.device.set_selection(None);
    world.pump();
    assert_eq!(transfer_events(&world.heard()), 0);
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert!(!cancelled(&pasted, &kept.id()), "{pasted:?}");
    assert_eq!(selection_of(&pasted, &devices.device), None);
    world.assert_served();
}

/// Verifies: decision 0303, item 3. Technique: state-transition.
/// Oracle: specification ("every request that would set a selection is
/// answered with `cancelled` to its source ... data-control's").
///
/// While the compositor grants the history nothing -- the session locked
/// -- its request is answered with `cancelled` and the seat keeps the
/// selection it has; granted again, it sets it.
#[test]
fn a_selection_the_history_asks_for_while_refused_is_cancelled_and_sets_nothing() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let kept = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let _ = world.heard();
    world.server.grants_control = Grants::Nothing;
    for primary in [false, true] {
        let source = control_source(&mut world, &history);
        if primary {
            history.device.set_primary_selection(Some(&source));
        } else {
            history.device.set_selection(Some(&source));
        }
        world.pump();
        let events = control_source_events(world.heard(), &source.id());
        assert!(
            matches!(
                events.as_slice(),
                [ext_data_control_source_v1::Event::Cancelled]
            ),
            "{events:?}"
        );
    }
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert!(
        !pasted
            .iter()
            .any(|event| matches!(event, Event::DataSource(id, _) if *id == kept.id())),
        "{pasted:?}"
    );
    assert_eq!(selection_of(&pasted, &devices.device), None);
    world.server.grants_control = Grants::Input;
    let source = control_source(&mut world, &history);
    history.device.set_selection(Some(&source));
    world.pump();
    let pasted = world.neighbour_heard(&mut copier.neighbour);
    assert!(selection_of(&pasted, &devices.device).is_some_and(|told| told.offer().is_some()));
    world.assert_served();
}

/// Verifies: R22.33 (every per-client resource bounded). Technique:
/// boundary. Oracle: specification.
///
/// The history may make [`quota::DATA_DEVICES`] data-control devices of a
/// seat; the one past them ends it with `wl_display.no_memory`.
#[test]
fn the_history_s_devices_are_bounded_as_every_data_device_is() {
    let mut world = World::<Server>::served_as(Access::Shell(ShellRole::ClipboardHistory));
    let manager: ExtDataControlManagerV1 = world.bind(DATA_CONTROL_VERSION);
    let devices: Vec<_> = (0..quota::DATA_DEVICES)
        .map(|_| manager.get_data_device(&world.seat, &world.queue(), ()))
        .collect();
    world.pump();
    world.assert_served();
    let _past = manager.get_data_device(&world.seat, &world.queue(), ());
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert!(message.contains("data-control devices"), "{message}");
    drop(devices);
}

/// Verifies: ext-data-control-v1's errors. Technique: partition.
/// Oracle: specification.
///
/// A source given to a second `set_selection` or `set_primary_selection`
/// ends the client with `used_source`; a type offered by a source once it
/// was set ends it with `invalid_offer`. Each type is kept once, as the
/// crate keeps a source's types.
#[test]
fn a_source_is_set_once_and_offers_no_type_after() {
    let (mut world, history, _copier, _devices) = history_and_copier();
    let source = control_source(&mut world, &history);
    source.offer(common::wire(TEXT));
    world.pump();
    let held: atomos_wayland_protocols::ext_data_control::server::ext_data_control_source_v1::ExtDataControlSourceV1 =
        world.on_server(&source);
    assert_eq!(
        held.data::<ControlSourceData>()
            .expect("a source of the crate's")
            .mime_types(),
        [TEXT]
    );
    history.device.set_selection(Some(&source));
    world.pump();
    history.device.set_primary_selection(Some(&source));
    let message = world.assert_refused("ext_data_control_device_v1", USED_SOURCE);
    assert!(message.contains("once"), "{message}");
    let (mut world, history, _copier, _devices) = history_and_copier();
    let source = control_source(&mut world, &history);
    history.device.set_primary_selection(Some(&source));
    world.pump();
    source.offer(common::wire("text/html"));
    let message = world.assert_refused("ext_data_control_source_v1", INVALID_OFFER);
    assert!(message.contains("once it was set"), "{message}");
}

/// Verifies: M22.161 (the history sets the selection). Technique:
/// state-transition. Oracle: specification ("To unset the selection, set
/// the source to NULL").
///
/// The history unsetting the clipboard, `set_selection(null)`, unsets it:
/// the copier's source told `cancelled`, the focused client told none.
#[test]
fn the_history_unsets_the_clipboard_by_setting_none() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let source = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let _ = world.heard();
    history.device.set_selection(None);
    world.pump();
    let heard = world.neighbour_heard(&mut copier.neighbour);
    assert!(cancelled(&heard, &source.id()), "{heard:?}");
    assert_eq!(
        selection_of(&heard, &devices.device),
        Some(Selected::Nothing)
    );
    assert_eq!(
        controlled_of(&world.heard(), &history.device, Which::Clipboard),
        Some(Selected::Nothing)
    );
    world.assert_served();
}

/// Verifies: R22.37 (a device is of the compositor's seat). Technique:
/// partition. Oracle: specification.
///
/// A data-control device asked for a seat that is none of the
/// compositor's ends its client with `wl_display`'s implementation error,
/// as the clipboard's and the primary selection's devices do.
#[test]
fn a_device_of_a_seat_none_of_the_compositor_s_ends_the_history() {
    let mut world = World::<Server>::served_as(Access::Shell(ShellRole::ClipboardHistory));
    let manager: ExtDataControlManagerV1 = world.bind(DATA_CONTROL_VERSION);
    let _foreign = world
        .handle()
        .create_global::<Server, ServerSeat, ForeignSeat>(1, ForeignSeat);
    let seat: wayland_client::protocol::wl_seat::WlSeat = world.bind_last(1);
    let _ = manager.get_data_device(&seat, &world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_display", IMPLEMENTATION),
        "the wl_seat is none of this compositor's seats"
    );
}

/// Verifies: ext-data-control-v1's destructors. Technique:
/// state-transition. Oracle: specification ("All objects created by the
/// manager will still remain valid").
///
/// The manager destroyed, its device is still told each copy; the device
/// destroyed, the next copy is told to the other device alone.
#[test]
fn the_manager_destroyed_leaves_its_device_and_a_device_destroyed_is_told_nothing() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let second = history
        .manager
        .get_data_device(&world.seat, &world.queue(), ());
    world.pump();
    let _ = world.heard();
    history.manager.destroy();
    let _ = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let heard = world.heard();
    for device in [&history.device, &second] {
        assert!(
            controlled_of(&heard, device, Which::Clipboard)
                .and_then(Selected::offer)
                .is_some(),
            "{heard:?}"
        );
    }
    second.destroy();
    let _ = neighbour_copied(&mut world, &mut copier, &devices, &[TEXT]);
    let heard = world.heard();
    assert!(
        controlled_of(&heard, &history.device, Which::Clipboard)
            .and_then(Selected::offer)
            .is_some()
    );
    assert_eq!(controlled_of(&heard, &second, Which::Clipboard), None);
    world.assert_served();
}

/// Verifies: R22.37 (a selection is never replaced by a request older
/// than it); M22.161. Technique: state-transition. Oracle: specification
/// (`wl_data_device.set_selection` names "the serial of the event that
/// triggered this request"; wlroots sets data-control's selection at the
/// display's next serial).
///
/// The history's choice is newer than every input a client was handed
/// before it: the copier's request naming the press its replaced copy was
/// made for, sent again, is refused -- its source told `cancelled` -- and
/// the history's source stays the selection.
#[test]
fn a_copy_of_an_input_before_the_history_s_choice_does_not_replace_it() {
    let (mut world, history, mut copier, devices) = history_and_copier();
    let pressed = world.input();
    let first = devices
        .manager
        .create_data_source(&copier.neighbour.queue(), ());
    first.offer(TEXT.to_owned());
    devices.device.set_selection(Some(&first), pressed);
    let _ = world.neighbour_heard(&mut copier.neighbour);
    let chosen = control_source(&mut world, &history);
    history.device.set_selection(Some(&chosen));
    world.pump();
    let _ = world.heard();
    let heard = world.neighbour_heard(&mut copier.neighbour);
    assert!(cancelled(&heard, &first.id()), "{heard:?}");
    let again = devices
        .manager
        .create_data_source(&copier.neighbour.queue(), ());
    again.offer(TEXT.to_owned());
    devices.device.set_selection(Some(&again), pressed);
    let heard = world.neighbour_heard(&mut copier.neighbour);
    assert!(cancelled(&heard, &again.id()), "{heard:?}");
    let events = control_source_events(world.heard(), &chosen.id());
    assert!(
        events.is_empty(),
        "the history's choice was replaced: {events:?}"
    );
    world.assert_served();
}

/// Verifies: ext-data-control-v1's `finished` ("the data control device
/// is no longer valid and should be destroyed by the client"). Technique:
/// state-transition. Oracle: specification.
///
/// The seat gone, each data-control device of it is told `finished`.
#[test]
fn the_seat_gone_its_data_control_devices_are_told_finished() {
    let (mut world, history, _copier, _devices) = history_and_copier();
    let second = history
        .manager
        .get_data_device(&world.seat, &world.queue(), ());
    world.pump();
    let _ = world.heard();
    let handle = world.handle();
    let serials = world.server.serials.clone();
    world.server.seat = common::server::seat::<Server>(&handle, serials);
    let heard = world.heard();
    for device in [&history.device, &second] {
        assert!(
            heard.iter().any(|event| matches!(
                event,
                Event::ControlDevice(id, ext_data_control_device_v1::Event::Finished)
                    if *id == device.id()
            )),
            "{heard:?}"
        );
    }
}
