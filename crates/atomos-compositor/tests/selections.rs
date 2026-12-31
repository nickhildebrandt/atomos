// SPDX-License-Identifier: GPL-3.0-or-later

//! Copy and paste and drag and drop between two clients of a headless
//! session: a selection granted for its client's own key or click alone and
//! offered to the window with the keyboard's focus, its data passed from
//! one client to the other through the receiver's pipe; a drag granted for
//! a button still held, following the pointer to another client's window,
//! dropped there, its icon drawn at the pointer, and cancelled where it
//! may not go on; both selections emptied when the session locks, none
//! set while it is locked, and a drag under way cancelled (decision
//! 0303); and the clipboard history told every copy but a sensitive one,
//! told none at the lock and refused while locked (decision 0303, items 6
//! and 7); and a copied secret taken off the clipboard by the session's
//! loop two minutes after it was copied, and read by a program only after
//! the person's key or click in it (D-20261227-2253-3), each said.

mod common;

use std::os::fd::{AsFd as _, BorrowedFd};

use atomos_compositor::desktop::Ground;
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAG_ENDED, COMPOSITOR_DRAG_REFUSED, COMPOSITOR_DRAG_STARTED,
    COMPOSITOR_SECRET_ENDED, COMPOSITOR_SECRET_WITHHELD,
};
use atomos_wayland::selection::SECRET_KEPT_US;
use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1::AtomosClipboardHistoryV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::ExtDataControlDeviceV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use atomos_wayland_protocols::primary_selection::client::{
    zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1,
    zwp_primary_selection_device_v1::ZwpPrimarySelectionDeviceV1,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::selection::SECRET_MARK;
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose,
};
use atomos_wayland_server::Resource as _;
use wayland_client::protocol::wl_data_device::WlDataDevice;
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;

use common::desktop::active;
use common::lock::{lock_client, lock_screen, unlock};
use common::transfer::{pipe, read_all, write_and_close};
use common::world::{Guest, World, drawn, heard_by, id, keys};

/// The keys and the button the tests press.
const KEY_TAB: u32 = 15;
const KEY_C: u32 = 46;
const KEY_LEFTALT: u32 = 56;
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;

/// The windows' colours, ARGB, and the icon's as the screen reads it back.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];

/// The type the tests copy and drag.
const TEXT: &str = "text/plain;charset=utf-8";
const URIS: &str = "text/uri-list";

/// A client's seat and its devices of both selections.
struct Devices {
    /// Its seat, kept bound.
    _seat: WlSeat,
    /// The data device manager, of version 3.
    manager: WlDataDeviceManager,
    /// Its data device.
    device: WlDataDevice,
    /// The primary selection's manager.
    primary_manager: ZwpPrimarySelectionDeviceManagerV1,
    /// Its primary selection device.
    primary: ZwpPrimarySelectionDeviceV1,
}

/// The seat of `world`'s client and its devices, bound before any window,
/// nothing heard yet.
fn devices(world: &mut World) -> Devices {
    let (seat, _keyboard, _pointer) = world.seat();
    let devices = devices_on(world, seat);
    world.told.take_heard();
    devices
}

/// The devices of both selections of `world`'s client made on `seat`, a
/// seat it bound, and what it was told of them left to be heard.
fn devices_on(world: &mut World, seat: WlSeat) -> Devices {
    let handle = world.handle();
    let manager: WlDataDeviceManager = world.bind("wl_data_device_manager", 3);
    let device = manager.get_data_device(&seat, &handle, ());
    let primary_manager: ZwpPrimarySelectionDeviceManagerV1 =
        world.bind("zwp_primary_selection_device_manager_v1", 1);
    let primary = primary_manager.get_device(&seat, &handle, ());
    world.pump();
    Devices {
        _seat: seat,
        manager,
        device,
        primary_manager,
        primary,
    }
}

/// The lines of copy and paste and of drag and drop among `heard`.
fn transfers(heard: Vec<String>) -> Vec<String> {
    const STARTS: [&str; 12] = [
        "data_offer ",
        "offer ",
        "selection ",
        "primary ",
        "drag ",
        "drop",
        "source_actions ",
        "action ",
        "target ",
        "send ",
        "cancelled",
        "dnd_",
    ];
    heard
        .into_iter()
        .filter(|line| {
            STARTS.iter().any(|start| line.starts_with(start)) || line.starts_with("source action ")
        })
        .collect()
}

/// The transfer lines `guest` heard since the last call.
fn guest_heard(world: &mut World, guest: &mut Guest) -> Vec<String> {
    transfers(heard_by(world, guest))
}

/// The transfer lines the world's client heard since the last call, its
/// connection pumped first.
fn host_heard(world: &mut World) -> Vec<String> {
    world.pump();
    transfers(world.told.take_heard())
}

/// Whether the session said each of `entries` since it was last asked,
/// each an instance of the message named first with the text after it;
/// every entry said taken.
fn said(world: &mut World, entries: &[(&str, &str)]) -> bool {
    let said = common::named(world.session.take_said());
    let found = entries.iter().all(|(message, line)| {
        said.iter()
            .any(|(_, of, held)| of == message && held == line)
    });
    assert!(found, "{entries:?} not among {said:?}");
    found
}

/// The last of `heard`.
fn last(heard: Vec<String>) -> Option<String> {
    heard.into_iter().last()
}

/// What `guest` reads through an offer kept from before, asked by
/// `receive`: the source's client is asked nothing, and the pipe reads its
/// end at once, the compositor's copy of the descriptor closed.
fn inert(world: &mut World, guest: &mut Guest, receive: impl FnOnce(BorrowedFd<'_>)) -> Vec<u8> {
    let (reader, writer) = pipe();
    receive(writer.as_fd());
    drop(writer);
    world.as_guest(guest, World::pump);
    assert_eq!(host_heard(world), Vec::<String>::new(), "the source asked");
    read_all(reader)
}

/// What a receiver reads: it asks `receive(mime_type)` of the offer, the
/// client of the source is asked to send and writes `data`.
fn passed(
    world: &mut World,
    guest: &mut Guest,
    receive: impl FnOnce(std::os::fd::BorrowedFd<'_>),
    data: &[u8],
) -> (String, Vec<u8>) {
    let (reader, writer) = pipe();
    receive(writer.as_fd());
    // The receiver's own copy of the writing end closed, as a toolkit
    // closes it once sent: the read ends with the source's.
    drop(writer);
    world.as_guest(guest, World::pump);
    world.until(|told| !told.sends.is_empty(), "the source asked to send");
    let (mime_type, fd) = world.told.sends.remove(0);
    write_and_close(fd, data);
    (mime_type, read_all(reader))
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The selection goes to the client with the keyboard's focus alone, told
/// before its keyboard enters (`wl_data_device.selection`), and its data
/// from client to client: the bytes the source wrote, read by the receiver
/// from its own pipe.
#[test]
fn a_copy_for_its_client_s_own_key_is_offered_to_the_window_focused_next_and_its_data_passes() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    let _window = world.shown(100, 80, RED);
    world.told.take_heard();
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let source = host.manager.create_data_source(&world.handle(), ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), serial);
    // The client with the focus is offered its own selection, too.
    let own = host_heard(&mut world);
    assert_eq!(own.len(), 3, "{own:?}");
    assert!(own[2].starts_with("selection "), "{own:?}");
    assert!(world.told.selections.last().is_some_and(Option::is_some));
    // The guest's window, launched, maps and takes the focus: the selection
    // first.
    let (guest_window, heard) = world.as_guest(&mut guest, |world| {
        let window = world.shown(60, 60, BLUE);
        (window, world.told.take_heard())
    });
    let offer = world
        .as_guest(&mut guest, |world| world.told.selections.last().cloned())
        .flatten()
        .expect("the selection offered");
    let offer_id = wayland_client::Proxy::id(&offer).protocol_id();
    let selected = heard
        .iter()
        .position(|line| *line == format!("selection {offer_id}"))
        .expect("the selection told");
    let entered = heard
        .iter()
        .position(|line| *line == format!("keyboard enter {} []", id(&guest_window.surface)))
        .expect("the keyboard entered");
    assert!(selected < entered, "{heard:?}");
    assert_eq!(
        transfers(heard),
        [
            format!("data_offer {offer_id}"),
            format!("offer {offer_id} {TEXT}"),
            format!("selection {offer_id}"),
            "primary selection none".to_owned(),
        ]
    );
    // The data passes from the host to the guest, not through the
    // compositor: the host writes to the guest's pipe.
    let (asked, read) = passed(
        &mut world,
        &mut guest,
        |fd| offer.receive(TEXT.to_owned(), fd),
        b"copied",
    );
    assert_eq!(asked, TEXT);
    assert_eq!(read, b"copied");
    // The source destroyed, the selection is gone.
    source.destroy();
    world.pump();
    assert_eq!(guest_heard(&mut world, &mut guest), ["selection none"]);
}

/// Verifies: R22.88, R22.37. Technique: scenario. Oracle: specification.
///
/// The person types into a window of one client while another client, a
/// program in the background, maps a window with no token: it shows
/// beneath the window typed into, wanting the person's attention; every key
/// after it goes on to the person's window, and it is offered neither
/// selection. Raised by the person's Alt+Tab, it is focused, and offered
/// both then.
#[test]
fn a_window_a_program_in_the_background_maps_takes_neither_the_keys_typed_nor_the_selections() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    let _typed_into = world.shown(200, 160, RED);
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), serial);
    let primary = host.primary_manager.create_source(&handle, ());
    primary.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&primary), serial);
    world.pump();
    world.told.take_heard();
    let typed_into = world.session.desktop().active().cloned();
    assert!(typed_into.is_some());
    // The program in the background maps its window; the person types on.
    let background = world.as_guest(&mut guest, |world| world.unasked(60, 60, BLUE));
    world.tap(KEY_C);
    world.pump();
    assert_eq!(world.session.desktop().active(), typed_into.as_ref());
    assert_eq!(
        keys(&mut world),
        ["key 46 pressed", "key 46 released"],
        "the keys after the map"
    );
    let guest_told = heard_by(&mut world, &mut guest);
    assert!(
        !guest_told
            .iter()
            .any(|line| line.starts_with("keyboard enter") || line.starts_with("key ")),
        "{guest_told:?}"
    );
    assert_eq!(transfers(guest_told), Vec::<String>::new());
    // Its window, the one of the two that is not the window typed into:
    // beneath it, wanting the person's attention.
    let windows = world.session.desktop().windows();
    let stacked = |id: Option<&atomos_wayland_server::ObjectId>| {
        windows
            .iter()
            .position(|window| Some(&window.toplevel.wl_surface().id()) == id)
    };
    let guest_window = windows
        .iter()
        .find(|window| {
            window.part.is_none()
                && window.location.is_some()
                && Some(&window.toplevel.wl_surface().id()) != typed_into.as_ref()
        })
        .expect("the guest's window held");
    assert!(guest_window.attention);
    let guest_id = guest_window.toplevel.wl_surface().id();
    assert!(stacked(Some(&guest_id)) < stacked(typed_into.as_ref()));
    // The person's Alt+Tab raises it: focused, offered both selections.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTALT, false);
    world.pump();
    assert_eq!(world.session.desktop().active(), Some(&guest_id));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Input));
    let guest_told = guest_heard(&mut world, &mut guest);
    assert!(
        guest_told.iter().any(|line| line.starts_with("selection ")),
        "{guest_told:?}"
    );
    assert!(
        guest_told
            .iter()
            .any(|line| line.starts_with("primary selection ") && line != "primary selection none"),
        "{guest_told:?}"
    );
    drop(background);
}

/// Verifies: R22.37. Technique: state-transition, partition. Oracle: specification.
///
/// A selection only for the client's own recent input, as Mutter grants
/// it: the focused host's request for a press older than its last is
/// refused, its source told `cancelled`; so are, once the focus went to
/// the guest and came back by the switcher -- the compositor's keys, no
/// press of the host's -- its press from before and the guest's own; and
/// its next key is granted, the control.
#[test]
fn a_copy_for_an_older_press_one_from_before_the_focus_moved_or_another_client_s_is_refused() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    // The host's window large at (60, 40), the guest's small on it at
    // (130, 90).
    let window = world.shown(200, 160, RED);
    world.told.take_heard();
    world.tap(KEY_C);
    let older = world.told.pressed.expect("the key's serial");
    world.tap(KEY_C);
    let newest = world.told.pressed.expect("the key's serial");
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), older);
    assert_eq!(
        host_heard(&mut world),
        ["cancelled"],
        "a press older than the last"
    );
    // The guest maps, has the focus and presses a key of its own.
    let _guest_window = world.as_guest(&mut guest, |world| world.shown(60, 60, BLUE));
    let theirs = world.as_guest(&mut guest, |world| {
        world.tap(KEY_C);
        world.told.pressed.expect("the guest's key's serial")
    });
    let _ = guest_heard(&mut world, &mut guest);
    // The switcher brings the host back.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&window.surface)));
    // Left by the focus when the guest mapped, the host was told its
    // primary selection is none; back, it is told both anew.
    assert_eq!(
        host_heard(&mut world),
        [
            "primary selection none",
            "selection none",
            "primary selection none"
        ]
    );
    host.device.set_selection(Some(&source), newest);
    host.device.set_selection(Some(&source), theirs);
    let primary = host.primary_manager.create_source(&handle, ());
    primary.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&primary), newest);
    host.primary.set_selection(Some(&primary), theirs);
    assert_eq!(
        host_heard(&mut world),
        [
            "cancelled",
            "cancelled",
            "primary cancelled",
            "primary cancelled"
        ],
        "a press from before the focus moved, and another client's"
    );
    // Its own key since: granted.
    world.tap(KEY_C);
    let own = world.told.pressed.expect("the key's serial");
    host.device.set_selection(Some(&source), own);
    let heard = host_heard(&mut world);
    assert!(
        heard
            .last()
            .is_some_and(|line| line.starts_with("selection ") && line != "selection none"),
        "{heard:?}"
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The primary selection by the clipboard's rules: made for a click,
/// offered to the window focused next, its bytes read by the receiver.
#[test]
fn a_primary_selection_made_by_a_click_is_offered_to_the_window_focused_next_and_its_data_passes() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    // The host's window, 100 x 80, centred at (110, 80): text selected
    // with a click into it.
    let _window = world.shown(100, 80, RED);
    world.point(120.0, 90.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press's serial");
    let source = host.primary_manager.create_source(&world.handle(), ());
    source.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&source), serial);
    world.pump();
    world.told.take_heard();
    let _guest_window = world.as_guest(&mut guest, |world| world.shown(60, 60, BLUE));
    let offer = world
        .as_guest(&mut guest, |world| {
            world.told.primary_selections.last().cloned()
        })
        .flatten()
        .expect("the primary selection offered");
    let offer_id = wayland_client::Proxy::id(&offer).protocol_id();
    assert_eq!(
        guest_heard(&mut world, &mut guest),
        [
            "selection none".to_owned(),
            format!("primary data_offer {offer_id}"),
            format!("primary offer {offer_id} {TEXT}"),
            format!("primary selection {offer_id}"),
        ]
    );
    // The middle click's paste: the guest reads what the host writes.
    let (asked, read) = passed(
        &mut world,
        &mut guest,
        |fd| offer.receive(common::wire(TEXT), fd),
        b"selected",
    );
    assert_eq!(asked, TEXT);
    assert_eq!(read, b"selected");
    // The host, which the focus left for the guest's window, was told its
    // primary selection is none, then asked to send.
    assert_eq!(
        host_heard(&mut world),
        [
            "primary selection none".to_owned(),
            format!("primary send {TEXT}")
        ]
    );
}

/// Two clients for a drag: the guest's window large at (60, 40), the
/// host's small on it at (130, 90) with the focus, each with its devices.
struct Dragging {
    world: World,
    host: Devices,
    guest: Guest,
    /// The guest's window's surface.
    target: WlSurface,
    /// The host's window's surface.
    origin: WlSurface,
}

fn dragging() -> Dragging {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let target = world.as_guest(&mut guest, |world| {
        let _devices = devices(world);
        world.shown(200, 160, GREEN).surface
    });
    let origin = world.shown(60, 60, BLUE).surface;
    // The guest told the selections as its window took the focus, then,
    // the focus gone to the host's window, its primary selection none:
    // taken.
    assert_eq!(
        guest_heard(&mut world, &mut guest),
        [
            "selection none",
            "primary selection none",
            "primary selection none"
        ]
    );
    world.told.take_heard();
    Dragging {
        world,
        host,
        guest,
        target,
        origin,
    }
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification, observation.
///
/// Drag and drop: started for the client's own press still held, entered,
/// moved and dropped only to the client under the pointer, the actions as
/// version 3 has them, the icon drawn by the compositor at the pointer --
/// read from the screen -- and gone with the drag.
#[test]
fn a_drag_follows_the_pointer_to_another_client_s_window_its_icon_drawn_and_drops_there() {
    let Dragging {
        mut world,
        host,
        mut guest,
        target,
        origin,
    } = dragging();
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press's serial");
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(URIS.to_owned());
    source.set_actions(DndAction::Copy | DndAction::Move);
    let icon = world.bare();
    host.device
        .start_drag(Some(&source), &origin, Some(&icon), serial);
    // Its buffer offset as GTK offsets it, by the point it was taken at:
    // up and to the left, clear of the pointer's own image.
    let buffer = world.buffer(8, 8, RED);
    icon.attach(Some(&buffer), 0, 0);
    icon.damage_buffer(0, 0, 8, 8);
    icon.offset(-10, -10);
    drawn(&mut world, &icon);
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("pointer leave {}", id(&origin))),
        "{heard:?}"
    );
    // The drag starts over the host's own window, offered to it as to any.
    let own = transfers(heard);
    assert!(
        own.last()
            .is_some_and(|line| line.starts_with(&format!("drag enter {} 10 10 ", id(&origin)))),
        "{own:?}"
    );
    // Over the guest's window, outside the host's.
    world.point(100.0, 80.0);
    assert_eq!(host_heard(&mut world), ["drag leave"]);
    let heard = guest_heard(&mut world, &mut guest);
    let offer = world
        .as_guest(&mut guest, |world| world.told.drag_offer.clone())
        .expect("the drag's offer");
    let offer_id = wayland_client::Proxy::id(&offer).protocol_id();
    assert_eq!(
        heard,
        [
            format!("data_offer {offer_id}"),
            format!("offer {offer_id} {URIS}"),
            "source_actions 3".to_owned(),
            format!("drag enter {} 40 40 {offer_id}", id(&target)),
        ]
    );
    // The icon drawn above the windows, its corner where its offset puts
    // it from the pointer: at (90, 70).
    drawn(&mut world, &icon);
    assert_eq!(world.pixel(94, 74), RED_READ);
    world.point(102.0, 82.0);
    assert_eq!(guest_heard(&mut world, &mut guest), ["drag motion 42 42"]);
    // The guest takes the type and would rather move.
    offer.accept(0, Some(URIS.to_owned()));
    offer.set_actions(DndAction::Copy | DndAction::Move, DndAction::Move);
    world.as_guest(&mut guest, World::pump);
    assert_eq!(
        host_heard(&mut world),
        [format!("target {URIS}"), "source action 2".to_owned()]
    );
    assert_eq!(guest_heard(&mut world, &mut guest), ["action 2"]);
    // Let go: dropped on the guest's window.
    world.button(BTN_LEFT, false);
    assert_eq!(guest_heard(&mut world, &mut guest), ["drop"]);
    assert_eq!(host_heard(&mut world), ["dnd_drop_performed"]);
    assert!(said(
        &mut world,
        &[
            (COMPOSITOR_DRAG_STARTED.name, "a drag began"),
            (COMPOSITOR_DRAG_ENDED.name, "a drag was dropped"),
        ]
    ));
    let (asked, read) = passed(
        &mut world,
        &mut guest,
        |fd| offer.receive(URIS.to_owned(), fd),
        b"file:///home/dropped\r\n",
    );
    assert_eq!(asked, URIS);
    assert_eq!(read, b"file:///home/dropped\r\n");
    offer.finish();
    world.as_guest(&mut guest, World::pump);
    assert_eq!(
        host_heard(&mut world),
        [format!("send {URIS}"), "dnd_finished".to_owned()]
    );
    // The icon is gone with the drag.
    drawn(&mut world, &origin);
    assert_eq!(world.pixel(94, 74), GREEN_READ);
}

/// A drag of a source of `text/uri-list` that copies, asked by the host
/// from `origin` for its press of `serial`.
fn drag_for(world: &mut World, host: &Devices, origin: &WlSurface, serial: u32) {
    let source = host.manager.create_data_source(&world.handle(), ());
    source.offer(URIS.to_owned());
    source.set_actions(DndAction::Copy);
    host.device.start_drag(Some(&source), origin, None, serial);
    world.pump();
}

/// Verifies: R22.37. Technique: state-transition, partition. Oracle: specification.
///
/// `start_drag` only for the client's own press still held -- a press let
/// go refused -- and a drag that cannot go on ends cleanly, cancelled: let
/// go over no surface, or the session away from the front of its seat; the
/// buttons then reach the clients again.
#[test]
fn a_drag_for_a_press_let_go_is_refused_and_one_let_go_over_nothing_or_left_away_is_cancelled() {
    let Dragging {
        mut world,
        host,
        mut guest,
        target: _,
        origin,
    } = dragging();
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let let_go = world.told.pressed.expect("the press's serial");
    drag_for(&mut world, &host, &origin, let_go);
    assert_eq!(host_heard(&mut world), ["cancelled"], "a press let go");
    let refused = common::named(world.session.take_said());
    let why = format!(
        "a drag was refused: it named the serial {let_go}, the last press of a button was \
         {let_go}, 0 button(s) are held"
    );
    assert!(
        refused.iter().any(|(_, message, line)| {
            *message == COMPOSITOR_DRAG_REFUSED.name && line.starts_with(&why)
        }),
        "{refused:?}"
    );
    assert_eq!(guest_heard(&mut world, &mut guest), Vec::<String>::new());
    // Held, dragged past every window and let go: cancelled.
    world.button(BTN_LEFT, true);
    let held = world.told.pressed.expect("the press's serial");
    drag_for(&mut world, &host, &origin, held);
    world.point(70.0, 50.0);
    world.point(5.0, 5.0);
    assert_eq!(
        last(guest_heard(&mut world, &mut guest)).as_deref(),
        Some("drag leave")
    );
    world.button(BTN_LEFT, false);
    assert_eq!(
        last(host_heard(&mut world)).as_deref(),
        Some("cancelled"),
        "let go over nothing"
    );
    assert!(said(
        &mut world,
        &[
            (COMPOSITOR_DRAG_STARTED.name, "a drag began"),
            (
                COMPOSITOR_DRAG_ENDED.name,
                "a drag was cancelled, let go over no window"
            )
        ]
    ));
    // Held, dragged over the guest's window, which takes nothing, and let
    // go there: cancelled.
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    let held = world.told.pressed.expect("the press's serial");
    drag_for(&mut world, &host, &origin, held);
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, false);
    assert_eq!(
        last(host_heard(&mut world)).as_deref(),
        Some("cancelled"),
        "let go where nothing was taken"
    );
    assert!(said(
        &mut world,
        &[(
            COMPOSITOR_DRAG_ENDED.name,
            "a drag was cancelled, its target took no type or no action"
        )]
    ));
    let _ = guest_heard(&mut world, &mut guest);
    // Held again over the host's window, and the session leaves the front
    // of its seat: cancelled; the buttons reach the clients once back.
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    let held = world.told.pressed.expect("the press's serial");
    drag_for(&mut world, &host, &origin, held);
    world.point(70.0, 50.0);
    let _over_the_guest = host_heard(&mut world);
    world.session.desktop_mut().set_in_front(false, 0);
    world.session.desktop_mut().set_in_front(true, 0);
    world.button(BTN_LEFT, false);
    // Back, the host has the keyboard again and is told the selections
    // anew.
    assert_eq!(
        host_heard(&mut world),
        [
            "cancelled",
            "primary selection none",
            "selection none",
            "primary selection none"
        ],
        "the session away"
    );
    assert_eq!(
        last(guest_heard(&mut world, &mut guest)).as_deref(),
        Some("drag leave")
    );
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&"button 272 pressed".to_owned()),
        "{heard:?}"
    );
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// `start_drag` named by another client's press, still held, is refused:
/// the host's source is cancelled.
#[test]
fn a_drag_named_by_another_client_s_held_press_is_refused() {
    let Dragging {
        mut world,
        host,
        mut guest,
        target: _,
        origin,
    } = dragging();
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    let theirs = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.pressed.expect("the guest's press's serial")
    });
    drag_for(&mut world, &host, &origin, theirs);
    // The press gave the guest's window the focus: the host was told its
    // primary selection is none, and its drag refused.
    assert_eq!(
        host_heard(&mut world),
        ["primary selection none", "cancelled"],
        "another client's press"
    );
    world.button(BTN_LEFT, false);
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification, observation.
///
/// A drag holds every button until the last is let go: another pressed and
/// let go while it goes on reaches no client and drops nothing. A drag
/// ends with its source -- said, and the buttons still held then reach no
/// client -- and its icon, committed after, is drawn no more. A drag named
/// by a key's press, with no button pressed, is refused, said so.
#[test]
fn a_drag_holds_every_button_ends_with_its_source_and_is_never_granted_for_a_key() {
    let Dragging {
        mut world,
        host,
        mut guest,
        target: _,
        origin,
    } = dragging();
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    let held = world.told.pressed.expect("the press's serial");
    let source = host.manager.create_data_source(&world.handle(), ());
    source.offer(URIS.to_owned());
    source.set_actions(DndAction::Copy);
    let icon = world.bare();
    host.device
        .start_drag(Some(&source), &origin, Some(&icon), held);
    world.pump();
    world.point(100.0, 80.0);
    let _ = guest_heard(&mut world, &mut guest);
    world.told.take_heard();
    // Another button pressed and let go, the first held: no client hears
    // of it, and the drag goes on.
    world.button(BTN_RIGHT, true);
    world.button(BTN_RIGHT, false);
    let guest_lines = heard_by(&mut world, &mut guest);
    world.pump();
    let host_lines = world.told.take_heard();
    for heard in [&guest_lines, &host_lines] {
        assert!(
            !heard.iter().any(|line| line.starts_with("button ")),
            "{heard:?}"
        );
    }
    assert!(!guest_lines.contains(&"drop".to_owned()), "{guest_lines:?}");
    world.point(102.0, 82.0);
    assert_eq!(guest_heard(&mut world, &mut guest), ["drag motion 42 42"]);
    // The source let go of: the drag ends, said; the button still held is
    // the drag's, and its release reaches no client.
    source.destroy();
    world.pump();
    assert_eq!(
        last(guest_heard(&mut world, &mut guest)).as_deref(),
        Some("drag leave")
    );
    assert!(said(
        &mut world,
        &[
            (COMPOSITOR_DRAG_STARTED.name, "a drag began"),
            (COMPOSITOR_DRAG_ENDED.name, "a drag ended: its source went")
        ]
    ));
    world.button(BTN_LEFT, false);
    let guest_lines = heard_by(&mut world, &mut guest);
    world.pump();
    let host_lines = world.told.take_heard();
    for heard in [&guest_lines, &host_lines] {
        assert!(
            !heard.iter().any(|line| line.starts_with("button ")),
            "{heard:?}"
        );
    }
    // The old icon committed with a buffer: drawn no more, where it would
    // have been, at the pointer moved by its offset.
    let buffer = world.buffer(8, 8, RED);
    icon.attach(Some(&buffer), 0, 0);
    icon.damage_buffer(0, 0, 8, 8);
    icon.offset(-10, -10);
    icon.commit();
    drawn(&mut world, &origin);
    assert_eq!(world.pixel(94, 74), GREEN_READ);
    // A key's press, with no button pressed: refused, said so.
    world.point(140.0, 100.0);
    world.told.take_heard();
    world.tap(KEY_C);
    let key = world.told.pressed.expect("the key's serial");
    drag_for(&mut world, &host, &origin, key);
    assert_eq!(host_heard(&mut world), ["cancelled"], "a key's press");
    let refused = common::named(world.session.take_said());
    let why = format!(
        "a drag was refused: it named the serial {key}, the last press of a button was none"
    );
    assert!(
        refused.iter().any(|(_, message, line)| {
            *message == COMPOSITOR_DRAG_REFUSED.name && line.starts_with(&why)
        }),
        "{refused:?}"
    );
}

/// Verifies: R22.36, R22.37. Technique: state-transition. Oracle: specification (decision 0303, items 1 and 5).
///
/// The lock empties both selections in the step that engages it: each
/// source told `cancelled`, the client with the keyboard told there is
/// none of either before its keyboard is told it left; after the unlock
/// there is still none -- nothing restored -- and an offer the client took
/// before the lock reads nothing, though its client has the focus again:
/// its source is no longer the selection, and is asked nothing.
#[test]
fn a_lock_empties_both_selections_and_an_offer_taken_before_it_reads_nothing_after_the_unlock() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    let _window = world.shown(100, 80, RED);
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), serial);
    let primary = host.primary_manager.create_source(&handle, ());
    primary.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&primary), serial);
    let _ = host_heard(&mut world);
    // The guest's window takes the focus, and is offered both.
    let guest_window = world.as_guest(&mut guest, |world| world.shown(60, 60, BLUE));
    let (offer, primary_offer) = world.as_guest(&mut guest, |world| {
        (
            world.told.selections.last().cloned().flatten(),
            world.told.primary_selections.last().cloned().flatten(),
        )
    });
    let offer = offer.expect("the clipboard offered");
    let primary_offer = primary_offer.expect("the primary selection offered");
    let _ = guest_heard(&mut world, &mut guest);
    let _ = host_heard(&mut world);
    // The session locks.
    let mut locker = lock_client(&mut world);
    assert_eq!(host_heard(&mut world), ["cancelled", "primary cancelled"]);
    let heard = heard_by(&mut world, &mut guest);
    let left = heard
        .iter()
        .position(|line| *line == format!("keyboard leave {}", id(&guest_window.surface)))
        .expect("the keyboard left");
    let emptied = heard
        .iter()
        .position(|line| line == "selection none")
        .expect("the clipboard told none");
    assert!(emptied < left, "{heard:?}");
    // Each told none in the lock's step, and the primary selection once
    // more as the focus leaves, as its protocol has it.
    assert_eq!(
        transfers(heard),
        [
            "selection none",
            "primary selection none",
            "primary selection none"
        ]
    );
    let _surface = lock_screen(&mut world, &mut locker);
    unlock(&mut world, &mut locker);
    // Back, the guest's window has the keyboard, and there is no selection.
    assert_eq!(
        guest_heard(&mut world, &mut guest),
        ["selection none", "primary selection none"]
    );
    // The offers from before the lock are inert.
    assert_eq!(
        inert(&mut world, &mut guest, |fd| offer
            .receive(TEXT.to_owned(), fd)),
        b""
    );
    assert_eq!(
        inert(&mut world, &mut guest, |fd| primary_offer
            .receive(common::wire(TEXT), fd)),
        b""
    );
}

/// Verifies: R22.36, R22.37. Technique: state-transition, partition. Oracle: specification (decision 0303, items 3 and 4).
///
/// While locked no request sets a selection, each source refused told
/// `cancelled`: an app's, by its press from before the lock, and the lock
/// screen's own for its own key; the lock screen's devices, made while it
/// has the keyboard, are offered nothing; a drag the lock screen asks for
/// its own press on its own surface is refused; and after the unlock the
/// app with the keyboard is offered no selection.
#[test]
fn while_locked_no_request_sets_a_selection_the_lock_is_offered_none_and_starts_no_drag() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let _window = world.shown(100, 80, RED);
    world.tap(KEY_C);
    let before = world.told.pressed.expect("the key's serial");
    let mut locker = lock_client(&mut world);
    let surface = lock_screen(&mut world, &mut locker);
    let _ = host_heard(&mut world);
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), before);
    let primary = host.primary_manager.create_source(&handle, ());
    primary.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&primary), before);
    assert_eq!(
        host_heard(&mut world),
        ["cancelled", "primary cancelled"],
        "a press from before the lock"
    );
    // The lock screen, which has the keyboard, makes its devices: offered
    // nothing.
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&surface))),
        "{heard:?}"
    );
    let seat = locker.seat.0.clone();
    let lock_devices = world.as_guest(&mut locker.guest, |world| devices_on(world, seat));
    assert_eq!(
        guest_heard(&mut world, &mut locker.guest),
        Vec::<String>::new(),
        "the lock screen's devices"
    );
    // Its own copy, for its own key: refused.
    let own = world.as_guest(&mut locker.guest, |world| {
        world.tap(KEY_C);
        world.told.pressed.expect("the lock screen's key's serial")
    });
    world.as_guest(&mut locker.guest, |world| {
        let handle = world.handle();
        let source = lock_devices.manager.create_data_source(&handle, ());
        source.offer(TEXT.to_owned());
        lock_devices.device.set_selection(Some(&source), own);
        let primary = lock_devices.primary_manager.create_source(&handle, ());
        primary.offer(common::wire(TEXT));
        lock_devices.primary.set_selection(Some(&primary), own);
    });
    assert_eq!(
        guest_heard(&mut world, &mut locker.guest),
        ["cancelled", "primary cancelled"],
        "the lock screen's own copy"
    );
    // Its own drag, for its own press held on its surface: refused.
    world.point(160.0, 120.0);
    world.button(BTN_LEFT, true);
    let pressed = world.as_guest(&mut locker.guest, |world| {
        world.pump();
        world
            .told
            .pressed
            .expect("the lock screen's press's serial")
    });
    world.as_guest(&mut locker.guest, |world| {
        let source = lock_devices.manager.create_data_source(&world.handle(), ());
        source.offer(URIS.to_owned());
        source.set_actions(DndAction::Copy);
        lock_devices
            .device
            .start_drag(Some(&source), &surface, None, pressed);
    });
    assert_eq!(
        guest_heard(&mut world, &mut locker.guest),
        ["cancelled"],
        "the lock screen's drag"
    );
    let refused = world.session.take_said();
    let why = format!(
        "a drag was refused: it named the serial {pressed}, the last press of a button was \
         {pressed}, 1 button(s) are held, and the pointer's grab is on its window; the session \
         is locked"
    );
    assert!(
        refused
            .iter()
            .any(|(_, message, line)| *message == &COMPOSITOR_DRAG_REFUSED && *line == why),
        "{refused:?}"
    );
    world.button(BTN_LEFT, false);
    // Unlocked: the app has the keyboard, and no selection; its press from
    // before the lock still grants nothing.
    let _ = host_heard(&mut world);
    unlock(&mut world, &mut locker);
    assert_eq!(
        host_heard(&mut world),
        ["selection none", "primary selection none"]
    );
    let stale = host.manager.create_data_source(&handle, ());
    stale.offer(TEXT.to_owned());
    host.device.set_selection(Some(&stale), before);
    assert_eq!(
        host_heard(&mut world),
        ["cancelled"],
        "a press from before the lock, after the unlock"
    );
}

/// Verifies: R22.36, R22.37. Technique: state-transition. Oracle: specification (decision 0303, items 1 and 4).
///
/// A client of the lock's role whose window has the keyboard when it locks
/// the session -- a window of its placed as any program's -- is told
/// nothing of either selection, before the lock or at its engagement: it is
/// never offered one, and so has none to be told is gone; the app's
/// sources are cancelled all the same.
#[test]
fn a_lock_client_with_the_keyboard_when_it_locks_is_told_nothing_of_the_selections() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let _window = world.shown(100, 80, RED);
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let handle = world.handle();
    let source = host.manager.create_data_source(&handle, ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), serial);
    let primary = host.primary_manager.create_source(&handle, ());
    primary.offer(common::wire(TEXT));
    host.primary.set_selection(Some(&primary), serial);
    let _ = host_heard(&mut world);
    let mut locker = world.shell(ShellRole::Lock);
    let (_devices, lock_window) = world.as_guest(&mut locker, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        let devices = devices_on(world, seat);
        (devices, world.shown(60, 60, BLUE))
    });
    assert_eq!(active(&world), Some(id(&lock_window.surface)));
    assert_eq!(
        host_heard(&mut world),
        ["primary selection none"],
        "the focus left the app"
    );
    let _lock = world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock accepted");
        lock
    });
    assert_eq!(host_heard(&mut world), ["cancelled", "primary cancelled"]);
    assert_eq!(
        guest_heard(&mut world, &mut locker),
        Vec::<String>::new(),
        "the lock client"
    );
}

/// Verifies: R22.36, R22.37. Technique: state-transition. Oracle: specification (decision 0303, item 3).
///
/// A drag under way when the session locks is cancelled, not dropped: the
/// client under the pointer told the drag left, its source told
/// `cancelled`, and the button let go after drops nothing.
#[test]
fn a_drag_under_way_when_the_session_locks_is_cancelled_and_dropped_nowhere() {
    let Dragging {
        mut world,
        host,
        mut guest,
        target,
        origin,
    } = dragging();
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    let held = world.told.pressed.expect("the press's serial");
    drag_for(&mut world, &host, &origin, held);
    world.point(100.0, 80.0);
    let over = last(guest_heard(&mut world, &mut guest));
    assert!(
        over.as_deref()
            .is_some_and(|line| line.starts_with(&format!("drag enter {} 40 40 ", id(&target)))),
        "{over:?}"
    );
    let _ = host_heard(&mut world);
    let _locker = lock_client(&mut world);
    assert_eq!(guest_heard(&mut world, &mut guest), ["drag leave"]);
    // The focus leaves the host, which is told its primary selection is
    // none; and its drag is cancelled.
    assert_eq!(
        host_heard(&mut world),
        ["primary selection none", "cancelled"]
    );
    world.button(BTN_LEFT, false);
    assert_eq!(guest_heard(&mut world, &mut guest), Vec::<String>::new());
    assert_eq!(host_heard(&mut world), Vec::<String>::new());
}

/// The clipboard history: a client of its role with its seat and a
/// data-control device, what it was told of that taken.
struct History {
    guest: Guest,
    _seat: WlSeat,
    manager: ExtDataControlManagerV1,
    device: ExtDataControlDeviceV1,
}

fn history(world: &mut World) -> History {
    let mut guest = world.shell(ShellRole::ClipboardHistory);
    let (seat, manager, device) = world.as_guest(&mut guest, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        let manager: ExtDataControlManagerV1 = world.bind("ext_data_control_manager_v1", 1);
        let device = manager.get_data_device(&seat, &world.handle(), ());
        world.until(
            |told| told.heard.iter().any(|line| line == "control primary none"),
            "the history told both selections",
        );
        world.told.take_heard();
        (seat, manager, device)
    });
    History {
        guest,
        _seat: seat,
        manager,
        device,
    }
}

/// The data-control lines the history heard since the last call.
fn history_heard(world: &mut World, history: &mut History) -> Vec<String> {
    heard_by(world, &mut history.guest)
        .into_iter()
        .filter(|line| line.starts_with("control "))
        .collect()
}

/// The host copies [`TEXT`] for its own key: its source.
fn copy(
    world: &mut World,
    host: &Devices,
) -> wayland_client::protocol::wl_data_source::WlDataSource {
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let source = host.manager.create_data_source(&world.handle(), ());
    source.offer(TEXT.to_owned());
    host.device.set_selection(Some(&source), serial);
    world.pump();
    source
}

/// Verifies: decision 0303, items 1, 3 and 6 (the QEMU claim's protocol
/// half: "a locked session reads nothing"). Technique: state-transition.
/// Oracle: specification.
///
/// The history is told the copy; the lock tells it none in the step that
/// empties the seat; while locked its own `set_selection` is answered with
/// `cancelled`; after the unlock nothing is restored, and its request sets
/// the selection the app with the keyboard is offered.
#[test]
fn a_lock_tells_the_history_none_and_refuses_its_selection_until_the_unlock() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut history = history(&mut world);
    let _window = world.shown(100, 80, RED);
    let _source = copy(&mut world, &host);
    let told = history_heard(&mut world, &mut history);
    assert_eq!(told.len(), 3, "{told:?}");
    assert!(told[1].ends_with(&format!(" {TEXT}")), "{told:?}");
    assert!(told[2].starts_with("control selection ") && told[2] != "control selection none");
    let _ = host_heard(&mut world);
    let mut locker = lock_client(&mut world);
    assert_eq!(
        history_heard(&mut world, &mut history),
        ["control selection none"]
    );
    // The app's own lines of the lock are the lock tests' (above).
    let _ = host_heard(&mut world);
    let refused = world.as_guest(&mut history.guest, |world| {
        let source = history.manager.create_data_source(&world.handle(), ());
        source.offer(common::wire(TEXT));
        history.device.set_selection(Some(&source));
        world.until(
            |told| told.heard.iter().any(|line| line == "control cancelled"),
            "the history's source cancelled",
        );
        source
    });
    assert_eq!(
        history_heard(&mut world, &mut history),
        ["control cancelled"]
    );
    let _surface = lock_screen(&mut world, &mut locker);
    unlock(&mut world, &mut locker);
    // Nothing restored: the app is told none, the history nothing anew.
    assert!(
        host_heard(&mut world)
            .iter()
            .all(|line| line == "selection none" || line == "primary selection none")
    );
    assert_eq!(
        history_heard(&mut world, &mut history),
        Vec::<String>::new()
    );
    drop(refused);
    world.as_guest(&mut history.guest, |world| {
        let source = history.manager.create_data_source(&world.handle(), ());
        source.offer(common::wire(TEXT));
        history.device.set_selection(Some(&source));
        world.pump();
    });
    world.until(
        |told| {
            told.heard
                .iter()
                .any(|line| line.starts_with("selection ") && line != "selection none")
        },
        "the app offered the history's selection",
    );
}

/// Verifies: decision 0303, item 7 (the breaker "a secret is never kept":
/// a copy from a sensitive field). Technique: partition, state-transition.
/// Oracle: specification (`TextState::is_sensitive`, decision 0222).
///
/// A copy made while the app's enabled field is a password is offered to
/// the app with the keyboard -- a password pastes -- and told to the
/// history as none; the same app's copy from a plain field is told.
#[test]
fn a_copy_from_a_password_field_is_pasted_but_never_told_to_the_history() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let host = devices_on(&mut world, seat.clone());
    let mut history = history(&mut world);
    let _window = world.shown(100, 80, RED);
    let manager: ZwpTextInputManagerV3 = world.bind("zwp_text_input_manager_v3", 1);
    let input = manager.get_text_input(&seat, &world.handle(), ());
    world.until(
        |told| {
            told.heard
                .iter()
                .any(|line| line.starts_with("text enter "))
        },
        "the text input entered",
    );
    input.enable();
    input.set_content_type(ContentHint::NONE, ContentPurpose::Password);
    input.commit();
    world.pump();
    world.told.take_heard();
    let _secret = copy(&mut world, &host);
    // Pasted: the app with the keyboard is offered it.
    assert!(
        host_heard(&mut world)
            .iter()
            .any(|line| line.starts_with("selection ") && line != "selection none")
    );
    assert_eq!(
        history_heard(&mut world, &mut history),
        ["control selection none"]
    );
    // The field a plain one: the next copy is told.
    input.set_content_type(ContentHint::NONE, ContentPurpose::Normal);
    input.commit();
    world.pump();
    let _plain = copy(&mut world, &host);
    let told = history_heard(&mut world, &mut history);
    assert!(
        told.last().is_some_and(
            |line| line.starts_with("control selection ") && line != "control selection none"
        ),
        "{told:?}"
    );
}

/// Verifies: D-20261224-1413-13 as the coordinator ruled on 2026-12-27
/// (review 1 of block clipboardholder): the desktop's half, which tells
/// the program that copied by the process the kernel named as it connected
/// (`copies::outlive`) and keeps nothing past the end of one it cannot
/// tell -- here an app served on a socket the kernel names no process of.
/// Technique: state-transition. Oracle: specification
/// (atomos-clipboard-history-v1.xml's `keep`: "where the program that
/// copied it is one whose copies the compositor lets go with it, source is
/// told cancelled at once").
///
/// The history gives a stand-in for the app's copy: it is told `cancelled`
/// at once, and when the app's source goes the app with the keyboard is
/// told the clipboard is none -- the copy went with its program.
#[test]
fn a_copy_of_a_program_the_desktop_cannot_tell_goes_with_it() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut history = history(&mut world);
    let _window = world.shown(100, 80, RED);
    let source = copy(&mut world, &host);
    let _ = host_heard(&mut world);
    let (_keeper, _stand_in) = world.as_guest(&mut history.guest, |world| {
        world.until(
            |told| told.controlled.last().is_some_and(Option::is_some),
            "the copy told to the history",
        );
        let offer = world
            .told
            .controlled
            .last()
            .cloned()
            .flatten()
            .expect("the copy's offer");
        world.told.take_heard();
        let keeper: AtomosClipboardHistoryV1 = world.bind("atomos_clipboard_history_v1", 1);
        let stand_in = history.manager.create_data_source(&world.handle(), ());
        stand_in.offer(common::wire(TEXT));
        keeper.keep(&offer, &stand_in);
        world.until(
            |told| told.heard.iter().any(|line| line == "control cancelled"),
            "the stand-in cancelled",
        );
        (keeper, stand_in)
    });
    source.destroy();
    world.pump();
    let pasted = host_heard(&mut world);
    assert!(
        pasted.iter().any(|line| line == "selection none"),
        "{pasted:?}"
    );
    let told = history_heard(&mut world, &mut history);
    assert!(!told.iter().any(|line| line == "control kept"), "{told:?}");
}

/// The host copies [`TEXT`] marked as a secret for its own key: its source.
fn copy_secret(
    world: &mut World,
    host: &Devices,
) -> wayland_client::protocol::wl_data_source::WlDataSource {
    world.tap(KEY_C);
    let serial = world.told.pressed.expect("the key's serial");
    let source = host.manager.create_data_source(&world.handle(), ());
    source.offer(TEXT.to_owned());
    source.offer(SECRET_MARK.to_owned());
    host.device.set_selection(Some(&source), serial);
    world.pump();
    source
}

/// The steps the session's loop is moved through, at the most, to reach a
/// copied secret's end: its own deadlines, each a turn.
const STEPS_TO_THE_END: u32 = 10_000;

/// Verifies: R22.37. Technique: boundary, scenario. Oracle: specification
/// (D-20261227-2253-3: "the system clears them after two minutes").
///
/// The session's loop names a copied secret's end among its deadlines and
/// wakes there by itself: moved from deadline to deadline, as nothing but
/// its own timers wakes it, it reaches the end two minutes after the copy,
/// not a microsecond before; there the host is told its sources are
/// cancelled and the clipboard and the primary selection, a secret it
/// selected at the same key, none, and the session says each.
#[test]
fn a_copied_secret_is_taken_off_the_clipboard_by_the_loop_two_minutes_after_it_was_copied() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let _window = world.shown(100, 80, RED);
    let _secret = copy_secret(&mut world, &host);
    let serial = world.told.pressed.expect("the key's serial");
    let selected = host.primary_manager.create_source(&world.handle(), ());
    selected.offer(common::wire(TEXT));
    selected.offer(common::wire(SECRET_MARK));
    host.primary.set_selection(Some(&selected), serial);
    world.pump();
    let copied_us = world.now_us();
    let end_us = copied_us + SECRET_KEPT_US;
    let _ = host_heard(&mut world);
    let _ = world.session.take_said();
    let mut steps = 0;
    while world.now_us() < end_us {
        assert!(world.step(), "the session named no deadline before the end");
        steps += 1;
        assert!(steps < STEPS_TO_THE_END, "the end never reached");
        if world.now_us() < end_us {
            assert!(
                !host_heard(&mut world)
                    .iter()
                    .any(|line| line == "selection none"),
                "taken off before its end, at {}",
                world.now_us()
            );
        }
    }
    assert_eq!(world.now_us(), end_us, "the loop woke at the end itself");
    let heard = host_heard(&mut world);
    for told in [
        "cancelled",
        "selection none",
        "primary cancelled",
        "primary selection none",
    ] {
        assert!(heard.iter().any(|line| line == told), "{told}: {heard:?}");
    }
    assert!(said(
        &mut world,
        &[
            (
                COMPOSITOR_SECRET_ENDED.name,
                "a copied secret was taken off the clipboard, its time there up"
            ),
            (
                COMPOSITOR_SECRET_ENDED.name,
                "a copied secret was taken off the primary selection, its time there up"
            )
        ]
    ));
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3: "a program gets a copied secret only after a click
/// or key in it").
///
/// The guest's window, shown after the host copied a secret, takes the
/// focus and is offered it; its read before the person's key in it reads
/// nothing, the host asked nothing, and the session says it withheld the
/// read; after a key typed into it, the guest reads what the host writes.
#[test]
fn a_program_reads_a_copied_secret_only_after_the_person_s_key_in_it() {
    let mut world = World::new(60_000);
    let host = devices(&mut world);
    let mut guest = world.guest();
    let _guest_devices = world.as_guest(&mut guest, devices);
    let _window = world.shown(100, 80, RED);
    let _secret = copy_secret(&mut world, &host);
    let _guest_window = world.as_guest(&mut guest, |world| world.shown(60, 60, BLUE));
    let offer = world
        .as_guest(&mut guest, |world| world.told.selections.last().cloned())
        .flatten()
        .expect("the secret offered");
    // The host, which the focus left, was told its primary selection is
    // none: that is all it heard.
    assert!(
        host_heard(&mut world)
            .iter()
            .all(|line| !line.starts_with("send ") && line != "cancelled")
    );
    let _ = world.session.take_said();
    assert_eq!(
        inert(&mut world, &mut guest, |fd| offer
            .receive(TEXT.to_owned(), fd)),
        b""
    );
    let withheld: Vec<String> = common::named(world.session.take_said())
        .into_iter()
        .filter(|(_, message, _)| *message == COMPOSITOR_SECRET_WITHHELD.name)
        .map(|(_, _, line)| line)
        .collect();
    assert!(
        withheld.len() == 1
            && withheld[0].ends_with(
                " asked to read a copied secret before a key, a button or an input \
                 method's text of the person's reached it: it read nothing"
            ),
        "{withheld:?}"
    );
    world.tap(KEY_TAB);
    let (asked, read) = passed(
        &mut world,
        &mut guest,
        |fd| offer.receive(TEXT.to_owned(), fd),
        b"secret",
    );
    assert_eq!(asked, TEXT);
    assert_eq!(read, b"secret");
}
