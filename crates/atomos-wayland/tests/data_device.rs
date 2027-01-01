// SPDX-License-Identifier: Apache-2.0

//! `wl_data_device_manager`, `wl_data_source`, `wl_data_device` and
//! `wl_data_offer` over the wire, for the clipboard: the global a client
//! asks for before anything else, what a source offers and the actions it
//! takes, each refusal the protocol names, and the selection -- offered to
//! the client with the keyboard's focus alone, set only by it for its own
//! input, its data passed between the two clients by the receiver's
//! descriptor, once, and never kept by the compositor (rules R22.37; the
//! oracle is wayland.xml's text of each request and event). Drag and drop
//! is `tests/drag.rs`'s.

mod common;

use std::io::PipeReader;
use std::os::fd::AsFd as _;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::UNREAD_DESCRIPTORS;
use atomos_testkit::kernel_user;
use atomos_wayland::access::{Access, SandboxIdentity};
use atomos_wayland::clients::passing::{ASKED_PASSES, ASKER_PASSES, HELD_PASSES};
use atomos_wayland::data_device::{DATA_DEVICE_MANAGER_VERSION, DataDeviceData, DataSourceData};
use atomos_wayland::quota;
use atomos_wayland::selection::{Kind, SECRET_KEPT_US, SecretTerms};
use atomos_wayland_harness::{Field, Grants, Harness};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_source_v1;
use atomos_wayland_protocols::selection::SECRET_MARK;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat as ServerSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_server::Resource;
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};
use wayland_client::protocol::wl_data_offer::WlDataOffer;
use wayland_client::protocol::wl_data_source::{self, WlDataSource};

use common::client::Event;
use common::history::cancelled;
use common::served::{ForeignSeat, Quiet, unresolved_key};
use common::transfer::{
    Devices, Selected, offered_types, partitions, pipe, primary_selection_of,
    primary_source_events, read_all, selection_of, serial, source_events, transfer_events,
    write_and_close,
};
use common::{Seated, World};

/// `wl_data_source.error`'s codes, as wayland.xml numbers them.
const INVALID_ACTION_MASK: u32 = 0;
const INVALID_SOURCE: u32 = 1;

/// `wl_display.error`'s `invalid_method` and `no_memory`.
const INVALID_METHOD: u32 = 1;
const NO_MEMORY: u32 = 2;

/// `wl_display.error`'s `implementation`.
const IMPLEMENTATION: u32 = 3;

/// The data the server keeps for the client's `source`.
fn kept(
    world: &World,
    source: &WlDataSource,
) -> (
    Vec<atomos_wayland_protocols::WireString>,
    Option<atomos_wayland_protocols::wayland::server::wl_data_device_manager::DndAction>,
) {
    let source: atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource =
        world.on_server(source);
    let data = source
        .data::<DataSourceData>()
        .expect("a source of the crate's");
    (data.mime_types(), data.actions())
}

/// A source of the world's client offering `text/plain`, made the
/// clipboard for an input of its own: the client has the focus.
fn copied(
    world: &mut World,
    manager: &WlDataDeviceManager,
    device: &wayland_client::protocol::wl_data_device::WlDataDevice,
) -> WlDataSource {
    let source = manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    source.offer("text/plain;charset=utf-8".to_owned());
    device.set_selection(Some(&source), world.input());
    world.pump();
    source
}

/// The key and the button the secrets' tests press: `A` and the left one.
const KEY_A: u32 = 30;
const BTN_LEFT: u32 = 0x110;

/// A source of the world's own client offering `text/plain` -- and the
/// secret's mark where `marked` -- made the clipboard for an input of its
/// own at `at_us` on the compositor's clock: the client has the focus.
fn copied_at(world: &mut World, ours: &Devices, marked: bool, at_us: i64) -> WlDataSource {
    world.server.now_us = at_us;
    let source = ours.manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    if marked {
        source.offer(SECRET_MARK.to_owned());
    }
    ours.device.set_selection(Some(&source), world.input());
    world.pump();
    source
}

/// What a `receive` of `text/plain` on `offer` by `theirs` reads, the
/// source answering with `data` where it is asked: the bytes read, and
/// whether the source was asked.
fn read_through(
    world: &mut World,
    theirs: &mut common::Seated,
    offer: &wayland_client::protocol::wl_data_offer::WlDataOffer,
    source: &WlDataSource,
    data: &[u8],
) -> (Vec<u8>, bool) {
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    let mut sends = source_events(world.heard(), &source.id());
    let asked = !sends.is_empty();
    if let Some(wl_data_source::Event::Send { fd, .. }) = sends.pop() {
        write_and_close(fd, data);
    }
    (read_all(reader), asked)
}

/// Verifies: R22.37. Technique: boundary, partition. Oracle: specification
/// (D-20261227-2253-3: "the system clears them after two minutes"; the
/// manual's "Two minutes after you copy a secret, it is taken off the
/// clipboard", `manual/src/desktop/shell.md`).
///
/// A copy marked sensitive -- its source offers the mark, or it was made
/// from a sensitive field -- stays the clipboard until [`SECRET_KEPT_US`]
/// after it was set, not a microsecond less, and is unset then as the lock
/// unsets it: its source told `cancelled`, the client with the focus told
/// there is none. A mark told late starts the time when it is told. Read
/// on the test's own clock, never waited for.
#[test]
fn a_secret_on_the_clipboard_is_unset_two_minutes_after_it_became_sensitive() {
    assert_eq!(SECRET_KEPT_US, 120_000_000, "the manual's two minutes");
    // Each ground: (the source offers the mark, from a sensitive field, the
    // mark told late).
    for (marked, field, late) in [
        (true, Field::Plain, false),
        (false, Field::Sensitive, false),
        (false, Field::Plain, true),
    ] {
        let mut world = World::new();
        let ours = world.devices();
        let _focused = world.focus_ours();
        world.server.field = field;
        let source = copied_at(&mut world, &ours, marked, 5_000_000);
        let became_us = if late {
            assert_eq!(
                world.server.seat.secret_deadline(),
                None,
                "not yet a secret"
            );
            world.server.now_us = 9_000_000;
            source.offer(SECRET_MARK.to_owned());
            world.pump();
            9_000_000
        } else {
            5_000_000
        };
        let end_us = became_us + SECRET_KEPT_US;
        assert_eq!(world.server.seat.secret_deadline(), Some(end_us));
        let _ = world.heard();
        assert_eq!(world.server.seat.end_secrets(end_us - 1), []);
        assert_eq!(
            transfer_events(&world.heard()),
            0,
            "{marked} {field:?} {late}"
        );
        assert_eq!(world.server.seat.end_secrets(end_us), [Kind::Clipboard]);
        let heard = world.heard();
        assert_eq!(selection_of(&heard, &ours.device), Some(Selected::Nothing));
        assert!(cancelled(&heard, &source.id()), "{marked} {field:?} {late}");
        assert_eq!(world.server.seat.secret_deadline(), None);
        assert_eq!(world.server.seat.end_secrets(end_us + 1), []);
        world.assert_served();
    }
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3).
///
/// A secret replaced before its end takes its end with it: an ordinary
/// copy after it has none, and stays past the secret's two minutes; a
/// secret copied after it ends two minutes after its own copy. A secret
/// set again -- here from a sensitive field -- keeps the end it had, never
/// a later one; the lock's unset takes the end too.
#[test]
fn a_secret_replaced_or_unset_before_its_end_takes_its_end_with_it() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let _secret = copied_at(&mut world, &ours, true, 1_000_000);
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(1_000_000 + SECRET_KEPT_US)
    );
    let plain = copied_at(&mut world, &ours, false, 50_000_000);
    assert_eq!(world.server.seat.secret_deadline(), None);
    let _ = world.heard();
    assert_eq!(
        world.server.seat.end_secrets(1_000_000 + SECRET_KEPT_US),
        []
    );
    assert!(
        !cancelled(&world.heard(), &plain.id()),
        "the ordinary copy ended"
    );
    let second = copied_at(&mut world, &ours, true, 60_000_000);
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(60_000_000 + SECRET_KEPT_US)
    );
    world.server.now_us = 70_000_000;
    world.server.field = Field::Sensitive;
    ours.device.set_selection(Some(&second), world.input());
    world.pump();
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(60_000_000 + SECRET_KEPT_US),
        "set again, the end stays"
    );
    world.server.seat.unset_selections();
    assert_eq!(world.server.seat.secret_deadline(), None);
    world.assert_served();
}

/// Verifies: R22.37. Technique: state-transition, partition. Oracle:
/// specification (D-20261227-2253-3: "a program gets a copied secret only
/// after a click or key in it").
///
/// The client with the focus, offered a secret, reads the end of the file
/// before any act of the person's reached it, its source asked nothing
/// and the compositor told whose read it withheld, once however often it
/// asks; after a key pressed in it, it reads the text. Offered anew --
/// the focus gone and back -- it needs a new act: a press of a button on
/// it serves it, one on another client's surface does not. An ordinary
/// copy is read before any act (the control).
#[test]
fn a_secret_is_read_only_after_a_key_or_a_button_of_the_person_s_reached_its_reader() {
    let mut world = World::new();
    let ours = world.devices();
    // Our client has a pointer, so that a click on its surface is told.
    let _pointer = world.seat.get_pointer(&world.queue(), ());
    world.pump();
    let ours_on_server = world.focus_ours();
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let their_client = theirs.neighbour.client.id();
    // The control: an ordinary copy passes at once.
    let plain = copied_at(&mut world, &ours, false, 1_000_000);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("the ordinary copy offered");
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &plain, b"plain");
    assert_eq!((read.as_slice(), asked), (&b"plain"[..], true));
    // The secret: copied by our client with the focus.
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    let secret = copied_at(&mut world, &ours, true, 2_000_000);
    let offered_secret = |world: &mut World, theirs: &mut common::Seated| {
        world
            .server
            .seat
            .set_keyboard_focus(Some(&theirs.surface_on_server));
        let heard = world.neighbour_heard(&mut theirs.neighbour);
        selection_of(&heard, &their_devices.device)
            .and_then(Selected::offer)
            .expect("the secret offered")
    };
    let offer = offered_secret(&mut world, &mut theirs);
    for _ in 0..2 {
        let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"secret");
        assert_eq!((read.as_slice(), asked), (&b""[..], false));
    }
    assert_eq!(
        world.server.secrets_withheld,
        std::slice::from_ref(&their_client),
        "said once an offer"
    );
    // A key pressed in it: served.
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    let _released = world.server.seat.key(0, KEY_A, false, &unresolved_key());
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"secret");
    assert_eq!((read.as_slice(), asked), (&b"secret"[..], true));
    // Offered anew: withheld again until a new act; a click on another
    // client's surface is none of its own.
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    let offer = offered_secret(&mut world, &mut theirs);
    world
        .server
        .seat
        .set_pointer_focus(Some((&ours_on_server, 1.0, 1.0)), 0);
    let _elsewhere = world.server.seat.pointer_button(0, BTN_LEFT, true);
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"secret");
    assert_eq!((read.as_slice(), asked), (&b""[..], false));
    assert_eq!(world.server.secrets_withheld.len(), 2);
    world
        .server
        .seat
        .set_pointer_focus(Some((&theirs.surface_on_server, 1.0, 1.0)), 0);
    let _clicked = world.server.seat.pointer_button(0, BTN_LEFT, true);
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"secret");
    assert_eq!((read.as_slice(), asked), (&b"secret"[..], true));
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// What a `receive` of `text/plain` on `offer` by the world's own client
/// reads, its own `source` answering with `data` where it is asked: the
/// bytes read, and whether the source was asked.
fn read_own(
    world: &mut World,
    offer: &wayland_client::protocol::wl_data_offer::WlDataOffer,
    source: &WlDataSource,
    data: &[u8],
) -> (Vec<u8>, bool) {
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    let mut sends = source_events(world.heard(), &source.id());
    let asked = !sends.is_empty();
    if let Some(wl_data_source::Event::Send { fd, .. }) = sends.pop() {
        write_and_close(fd, data);
    }
    (read_all(reader), asked)
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3: "a program gets a copied secret only after a click
/// or key in it" -- in it since it was given the secret).
///
/// An act counts for the offer it came after: a key pressed in a client
/// before a secret replaced the selection is none for the secret, which
/// is withheld until a new key; and a key pressed while the selection was
/// an ordinary one is none for it once its source marks it late -- it is
/// offered anew as a secret then, and served after a key since.
#[test]
fn an_act_counts_for_the_selection_it_came_after() {
    let mut world = World::new();
    let ours = world.devices();
    let _keyboard = world.seat.get_keyboard(&world.queue(), ());
    world.pump();
    let ours_on_server = world.focus_ours();
    // Pressed before the secret replaced the selection: none for it.
    let _plain = copied_at(&mut world, &ours, false, 1_000_000);
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    let _released = world.server.seat.key(0, KEY_A, false, &unresolved_key());
    let _ = world.heard();
    let secret = copied_at(&mut world, &ours, true, 2_000_000);
    let offer = selection_of(&world.heard(), &ours.device)
        .and_then(Selected::offer)
        .expect("the secret offered to its own client");
    assert_eq!(
        read_own(&mut world, &offer, &secret, b"secret"),
        (Vec::new(), false)
    );
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    assert_eq!(
        read_own(&mut world, &offer, &secret, b"secret"),
        (b"secret".to_vec(), true)
    );
    // Pressed while it was ordinary, marked late: withheld until a new key.
    let _released = world.server.seat.key(0, KEY_A, false, &unresolved_key());
    let late = copied_at(&mut world, &ours, false, 3_000_000);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let offer = selection_of(
        &world.neighbour_heard(&mut theirs.neighbour),
        &their_devices.device,
    )
    .and_then(Selected::offer)
    .expect("the ordinary copy offered");
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    late.offer(SECRET_MARK.to_owned());
    world.pump();
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(3_000_000 + SECRET_KEPT_US)
    );
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &late, b"late");
    assert_eq!((read.as_slice(), asked), (&b""[..], false));
    let _released = world.server.seat.key(0, KEY_A, false, &unresolved_key());
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &late, b"late");
    assert_eq!((read.as_slice(), asked), (&b"late"[..], true));
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3: "a program gets a copied secret only after a click
/// or key in it" -- on a touch screen, a point put down in it is its
/// click).
///
/// A point of a touch screen put down on the surface of a client that
/// holds no `wl_touch` is told to nobody and serves it nothing; once it
/// holds one, a point put down on its surface serves it the secret.
#[test]
fn a_point_of_a_touch_screen_put_down_in_the_reader_is_its_click() {
    let mut world = World::new();
    let ours = world.devices();
    world.server.seat.set_touch(true);
    world.pump();
    let ours_on_server = world.focus_ours();
    let secret = copied_at(&mut world, &ours, true, 1_000_000);
    let offer = selection_of(&world.heard(), &ours.device)
        .and_then(Selected::offer)
        .expect("the secret offered to its own client");
    assert_eq!(
        read_own(&mut world, &offer, &secret, b"secret"),
        (Vec::new(), false)
    );
    // No `wl_touch` of its own: the point is told to nobody.
    let _untold = world
        .server
        .seat
        .touch_down(0, 0, &ours_on_server, 1.0, 1.0);
    let _up = world.server.seat.touch_up(0, 0);
    assert_eq!(
        read_own(&mut world, &offer, &secret, b"secret"),
        (Vec::new(), false)
    );
    let _touch = world.seat.get_touch(&world.queue(), ());
    world.pump();
    let _down = world
        .server
        .seat
        .touch_down(0, 1, &ours_on_server, 1.0, 1.0);
    assert_eq!(
        read_own(&mut world, &offer, &secret, b"secret"),
        (b"secret".to_vec(), true)
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification
/// (D-20261227-2253-3: "the system clears them after two minutes" -- the
/// end holds against the program that copied the secret too).
///
/// A secret that ended spends the input it was copied by: its program
/// asking to set it again, or another copy, by that input's serial is
/// refused, the source told `cancelled`; a new input of the person's sets
/// a copy as ever.
#[test]
fn a_secret_that_ended_is_not_set_again_by_the_input_it_was_copied_by() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    world.server.now_us = 1_000_000;
    let input = world.input();
    let source = ours.manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    source.offer(SECRET_MARK.to_owned());
    ours.device.set_selection(Some(&source), input);
    world.pump();
    let end_us = 1_000_000 + SECRET_KEPT_US;
    assert_eq!(world.server.seat.end_secrets(end_us), [Kind::Clipboard]);
    let _ = world.heard();
    world.server.now_us = end_us;
    let again = ours.manager.create_data_source(&world.queue(), ());
    again.offer("text/plain".to_owned());
    again.offer(SECRET_MARK.to_owned());
    ours.device.set_selection(Some(&again), input);
    world.pump();
    assert_eq!(world.server.seat.secret_deadline(), None, "set again");
    let heard = world.heard();
    assert!(cancelled(&heard, &again.id()), "the copy refused");
    assert_eq!(selection_of(&heard, &ours.device), None);
    let copied = copied_at(&mut world, &ours, true, end_us);
    assert_eq!(
        world.server.seat.secret_deadline(),
        Some(end_us + SECRET_KEPT_US),
        "a new input sets it"
    );
    assert!(!cancelled(&world.heard(), &copied.id()));
    world.assert_served();
}

/// The mime type the test's compositor narrows a secret's terms for, as it
/// would a dialog's copy meant to be pasted once.
const ONCE: &str = "application/x-atomos-test-once";

/// Verifies: R22.37. Technique: boundary, partition. Oracle: specification
/// (decision 0303's amendment of 2026-12-31: one timer and one gate hold
/// every secret selection, which the compositor may narrow for an offer,
/// never widen).
///
/// Terms of 30 s end a secret 30 s after its copy; terms longer than
/// [`SECRET_KEPT_US`] end it at [`SECRET_KEPT_US`]; a secret the terms are
/// not given for keeps the default (the control). Terms asked when the
/// mark comes late shorten the end from then, and default terms asked at
/// a later mark never move it later. A gate narrowed to a key withholds
/// the secret after a button pressed in its reader, and serves it after a
/// key.
#[test]
fn a_secret_s_terms_may_shorten_its_end_and_narrow_its_gate_never_widen_them() {
    let narrowed = |kept_us| {
        Some((
            ONCE,
            SecretTerms {
                kept_us,
                key_only: true,
            },
        ))
    };
    let made = |world: &mut World, ours: &Devices, types: &[&str]| {
        let source = ours.manager.create_data_source(&world.queue(), ());
        for mime_type in types {
            source.offer((*mime_type).to_owned());
        }
        ours.device.set_selection(Some(&source), world.input());
        world.pump();
        source
    };
    // Shorter, longer, and not given for the offer.
    for (kept_us, types, end_us) in [
        (30_000_000, &[SECRET_MARK, ONCE][..], 31_000_000),
        (
            500_000_000,
            &[SECRET_MARK, ONCE][..],
            1_000_000 + SECRET_KEPT_US,
        ),
        (30_000_000, &[SECRET_MARK][..], 1_000_000 + SECRET_KEPT_US),
    ] {
        let mut world = World::new();
        let ours = world.devices();
        let _focused = world.focus_ours();
        world.server.narrowed = narrowed(kept_us);
        world.server.now_us = 1_000_000;
        let _source = made(&mut world, &ours, types);
        assert_eq!(
            world.server.seat.secret_deadline(),
            Some(end_us),
            "{kept_us} {types:?}"
        );
        world.assert_served();
    }
    // Marked late: the terms count from the mark, and never lengthen it.
    let mut world = World::new();
    let ours = world.devices();
    let ours_on_server = world.focus_ours();
    world.server.narrowed = narrowed(30_000_000);
    world.server.now_us = 1_000_000;
    let source = made(&mut world, &ours, &["text/plain", ONCE]);
    assert_eq!(world.server.seat.secret_deadline(), None);
    world.server.now_us = 5_000_000;
    source.offer(SECRET_MARK.to_owned());
    world.pump();
    assert_eq!(world.server.seat.secret_deadline(), Some(35_000_000));
    world.server.narrowed = None;
    world.server.now_us = 20_000_000;
    source.offer(SECRET_MARK.to_owned());
    world.pump();
    assert_eq!(world.server.seat.secret_deadline(), Some(35_000_000));
    // The gate narrowed to a key: a button is not enough.
    world.server.narrowed = narrowed(30_000_000);
    let secret = made(&mut world, &ours, &["text/plain", SECRET_MARK, ONCE]);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let offer = selection_of(
        &world.neighbour_heard(&mut theirs.neighbour),
        &their_devices.device,
    )
    .and_then(Selected::offer)
    .expect("the secret offered");
    world
        .server
        .seat
        .set_pointer_focus(Some((&theirs.surface_on_server, 1.0, 1.0)), 0);
    let _clicked = world.server.seat.pointer_button(0, BTN_LEFT, true);
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"once");
    assert_eq!((read.as_slice(), asked), (&b""[..], false));
    let _pressed = world.server.seat.key(0, KEY_A, true, &unresolved_key());
    let (read, asked) = read_through(&mut world, &mut theirs, &offer, &secret, b"once");
    assert_eq!((read.as_slice(), asked), (&b"once"[..], true));
    world.server.seat.set_keyboard_focus(Some(&ours_on_server));
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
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

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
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

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
///
/// RFC 6838 section 4.2: a type and a subtype of 127 characters each and
/// the slash, 255 bytes, is the longest type; each is kept once.
#[test]
fn a_source_keeps_each_mime_type_offered_once_up_to_the_longest_a_type_can_be() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    source.offer("text/plain;charset=utf-8".to_owned());
    source.offer("text/plain".to_owned());
    let longest = format!("{}/{}", "a".repeat(127), "b".repeat(127));
    assert_eq!(longest.len(), quota::MIME_TYPE_BYTES);
    source.offer(longest.clone());
    world.pump();
    assert_eq!(
        kept(&world, &source),
        (
            vec![
                common::wire("text/plain"),
                common::wire("text/plain;charset=utf-8"),
                common::wire(&longest)
            ],
            None
        )
    );
    source.destroy();
    world.assert_served();
}

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
///
/// One byte past the longest type is no type: the request is malformed,
/// and the client is told so, not ignored.
#[test]
fn a_mime_type_longer_than_any_type_ends_the_client_with_invalid_method() {
    let mut world = World::new();
    let manager: WlDataDeviceManager = world.bind(3);
    let source = manager.create_data_source(&world.queue(), ());
    source.offer(format!("{}/{}c", "a".repeat(127), "b".repeat(127)));
    assert_eq!(
        world.assert_refused("wl_display", INVALID_METHOD),
        "a mime type of 256 bytes is longer than any type, 255 at the most"
    );
}

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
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

/// Verifies: R22.37. Technique: partition. Oracle: specification.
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

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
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

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// `wl_data_source.set_actions` is made before `start_drag` alone
/// (wayland.xml): after it, though the source set none before, it is
/// `invalid_action_mask`, as Weston and Mutter refuse it.
#[test]
fn actions_set_after_the_drag_started_are_invalid_action_mask() {
    let mut world = World::new();
    let ours = world.devices();
    let source = ours.manager.create_data_source(&world.queue(), ());
    let origin = world.surface();
    ours.device
        .start_drag(Some(&source), &origin, None, world.input());
    source.set_actions(DndAction::Copy);
    assert_eq!(
        world.assert_refused("wl_data_source", INVALID_ACTION_MASK),
        "a data source's actions are set before its drag starts"
    );
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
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

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
///
/// A client makes `quota::DATA_DEVICES` data devices of a seat, of the
/// clipboard's and of the primary selection's each; the next of either
/// ends it with `wl_display.no_memory`.
#[test]
fn a_client_past_its_data_devices_is_ended_with_no_memory() {
    for primary in [false, true] {
        let mut world = World::new();
        let devices = world.devices();
        // One of each made already, by `devices`.
        for _ in 1..quota::DATA_DEVICES {
            if primary {
                let _ = devices
                    .primary_manager
                    .get_device(&world.seat, &world.queue(), ());
            } else {
                let _ = devices
                    .manager
                    .get_data_device(&world.seat, &world.queue(), ());
            }
        }
        world.assert_served();
        if primary {
            let _ = devices
                .primary_manager
                .get_device(&world.seat, &world.queue(), ());
        } else {
            let _ = devices
                .manager
                .get_data_device(&world.seat, &world.queue(), ());
        }
        let kind = if primary {
            "primary selection devices"
        } else {
            "data devices"
        };
        assert_eq!(
            world.assert_refused("wl_display", NO_MEMORY),
            format!(
                "at most {} {kind} of one client on a seat",
                quota::DATA_DEVICES
            ),
            "the primary selection's: {primary}"
        );
    }
}

/// Verifies: R22.37. Technique: boundary. Oracle: specification.
///
/// A device released, of the clipboard's or the primary selection's, gives
/// its place under `quota::DATA_DEVICES` back: at the bound, one released
/// and one made again, the client is served.
#[test]
fn a_released_device_gives_its_place_under_the_bound_back() {
    for primary in [false, true] {
        let mut world = World::new();
        let devices = world.devices();
        // One of each made already, by `devices`.
        for _ in 1..quota::DATA_DEVICES {
            if primary {
                let _ = devices
                    .primary_manager
                    .get_device(&world.seat, &world.queue(), ());
            } else {
                let _ = devices
                    .manager
                    .get_data_device(&world.seat, &world.queue(), ());
            }
        }
        if primary {
            devices.primary.destroy();
            let _ = devices
                .primary_manager
                .get_device(&world.seat, &world.queue(), ());
        } else {
            devices.device.release();
            let _ = devices
                .manager
                .get_data_device(&world.seat, &world.queue(), ());
        }
        world.assert_served();
    }
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A data device, of the clipboard's or the primary selection's, asked for
/// a seat that is none of the compositor's ends its client with
/// `wl_display`'s implementation error, as a lock surface on another's
/// output does, rather than leave the device without its seat.
#[test]
fn a_device_of_a_seat_none_of_the_compositor_s_ends_its_client() {
    for primary in [false, true] {
        let mut world = World::new();
        let devices = world.devices();
        let _foreign = world
            .handle()
            .create_global::<Harness, ServerSeat, ForeignSeat>(1, ForeignSeat);
        let seat: wayland_client::protocol::wl_seat::WlSeat = world.bind_last(1);
        if primary {
            let _ = devices
                .primary_manager
                .get_device(&seat, &world.queue(), ());
        } else {
            let _ = devices.manager.get_data_device(&seat, &world.queue(), ());
        }
        assert_eq!(
            world.assert_refused("wl_display", IMPLEMENTATION),
            "the wl_seat is none of this compositor's seats",
            "the primary selection's: {primary}"
        );
    }
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// An offer whose source is gone asks nothing of anyone: its `receive` is
/// served, and the receiver's descriptor, which the compositor closes, reads
/// as empty.
#[test]
fn a_receive_after_its_source_ended_reads_nothing() {
    let mut world = World::new();
    let devices = world.devices();
    let _focused = world.focus_ours();
    let source = devices.manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    devices.device.set_selection(Some(&source), world.input());
    let heard = world.heard();
    let offer = selection_of(&heard, &devices.device)
        .and_then(Selected::offer)
        .expect("offered to its own client, which has the focus");
    source.destroy();
    world.pump();
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    world.assert_served();
    assert_eq!(read_all(reader), b"");
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
#[test]
fn a_device_is_made_for_its_seat() {
    let mut world = World::new();
    let devices = world.devices();
    let held: atomos_wayland_protocols::wayland::server::wl_data_device::WlDataDevice =
        world.on_server(&devices.device);
    let seat: atomos_wayland_protocols::wayland::server::wl_seat::WlSeat =
        world.on_server(&world.seat);
    assert_eq!(
        held.data::<DataDeviceData>()
            .expect("a device's data")
            .seat(),
        &seat
    );
    world.assert_served();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
#[test]
fn a_drag_and_drop_source_made_the_selection_is_invalid_source() {
    let mut world = World::new();
    let devices = world.devices();
    let source = devices.manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Copy);
    devices.device.set_selection(Some(&source), 1);
    assert_eq!(
        world.assert_refused("wl_data_source", INVALID_SOURCE),
        "a drag-and-drop source is no selection"
    );
    assert!(world.server.selection_grants.borrow().is_empty());
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// wayland.xml, `wl_data_device.selection`: "sent to a client immediately
/// before receiving keyboard focus"; `wl_data_offer.receive` and
/// `wl_data_source.send`: the data goes through the receiver's descriptor
/// from the source's client. The bytes the source writes are the bytes
/// the receiver reads, through one `send` for one `receive`.
#[test]
fn the_client_given_the_focus_is_offered_the_clipboard_and_reads_it_from_the_source() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let _ = world.heard();
    // The neighbour has no focus yet: it was offered nothing.
    assert_eq!(
        transfer_events(&world.neighbour_heard(&mut theirs.neighbour)),
        0
    );
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered to the client with the focus");
    assert_eq!(
        offered_types(&heard, &offer.id()),
        ["text/plain", "text/plain;charset=utf-8"]
    );
    // The selection comes before the keyboard's entry.
    let selection_at = heard
        .iter()
        .position(|event| matches!(event, Event::DataDevice(..)))
        .expect("offered");
    let entry_at = heard
        .iter()
        .position(|event| matches!(event, Event::Keyboard(..)))
        .expect("entered");
    assert!(selection_at < entry_at, "{heard:?}");
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    let mut sends = source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "one send for one receive: {sends:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the source was asked to send");
    };
    assert_eq!(mime_type, "text/plain");
    write_and_close(fd, b"copied text");
    assert_eq!(read_all(reader), b"copied text");
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.64. Technique: scenario, state transition. Oracle: the
/// source's `send`, and what the source writes read by the receiver.
///
/// A source whose client holds a message's worth of descriptors passed it
/// unread -- DMA-BUF format tables it asked for and did not read -- is
/// asked to `send` only once it read: the receiver's descriptor waits in
/// the compositor meanwhile, and goes at the turn after the source's
/// client read; the receiver reads what the source wrote.
#[test]
fn a_send_to_a_source_that_holds_a_message_s_worth_unread_waits_for_its_reading() {
    let mut world = World::through_clients();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(4);
    let _ = world.heard();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered to the client with the focus");
    let queue = world.queue();
    for _ in 0..UNREAD_DESCRIPTORS {
        dmabuf.get_default_feedback(&queue, ());
    }
    world.pump_unread();
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    theirs.neighbour.sent();
    drop(writer);
    world.pump_unread();
    let early = source_events(world.read(), &source.id());
    assert!(early.is_empty(), "nothing before its reading: {early:?}");
    let mut sends = source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "one send for one receive: {sends:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the source was asked to send");
    };
    assert_eq!(mime_type, "text/plain");
    write_and_close(fd, b"copied text");
    assert_eq!(read_all(reader), b"copied text");
    world.assert_neighbour_served(&mut theirs.neighbour);
    assert_eq!(world.take_dropped(), []);
}

/// The world's own client, given the focus, made the clipboard's source,
/// then holding a message's worth of descriptors passed it unread --
/// DMA-BUF format tables it asked for and did not read --, so that what is
/// asked of its source waits: the source, and the client's devices.
fn unreading_source(world: &mut World) -> (WlDataSource, Devices) {
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(world, &ours.manager, &ours.device);
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(4);
    let _ = world.heard();
    let queue = world.queue();
    for _ in 0..UNREAD_DESCRIPTORS {
        dmabuf.get_default_feedback(&queue, ());
    }
    world.pump_unread();
    (source, ours)
}

/// A neighbour of the world's of `access`, seated, given the keyboard's
/// focus: the clipboard's offer it is made, and its devices.
fn focused_neighbour(world: &mut World, access: Access) -> (Seated, WlDataOffer, Devices) {
    let mut theirs = world.seated_neighbour_as(access);
    let devices = world.neighbour_devices(&mut theirs);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &devices.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered to the client with the focus");
    (theirs, offer, devices)
}

/// A sandboxed app's instance `instance`: a program of its own, whatever
/// the test's process.
fn paster_instance(instance: &str) -> Access {
    Access::Sandboxed(SandboxIdentity {
        engine: None,
        app_id: Some("org.example.Paster".to_owned()),
        instance_id: Some(instance.to_owned()),
    })
}

/// `theirs` asks `offer` for its text, the compositor turning while the
/// world's client reads nothing: the end it reads.
fn pasting(world: &mut World, theirs: &mut Seated, offer: &WlDataOffer) -> PipeReader {
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    theirs.neighbour.sent();
    drop(writer);
    world.pump_unread();
    reader
}

/// Whether `reader` reads its end now -- every writer closed, nothing
/// written --, asked without waiting: a paste refused, where one waiting
/// would hold the compositor's writer.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn ended_at_once(reader: &PipeReader) -> bool {
    let mut asked = [PollFd::new(reader, PollFlags::IN)];
    let now = atomos_syscall::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut asked, Some(&now)).expect("polled") == 1
        && read_all(reader.try_clone().expect("a duplicate")).is_empty()
}

/// The world's client reads at last: each `send` its source is asked, in
/// order, answered with its place, and what each of `readers` reads, in
/// the same order.
fn each_send_answered(
    world: &mut World,
    source: &WlDataSource,
    readers: Vec<PipeReader>,
) -> Vec<Vec<u8>> {
    let sends = source_events(world.heard(), &source.id());
    assert_eq!(
        sends.len(),
        readers.len(),
        "a send for each waiting: {sends:?}"
    );
    for (place, send) in sends.into_iter().enumerate() {
        let wl_data_source::Event::Send { mime_type, fd } = send else {
            panic!("the source was asked to send");
        };
        assert_eq!(mime_type, "text/plain");
        write_and_close(fd, format!("paste {place}").as_bytes());
    }
    readers.into_iter().map(read_all).collect()
}

/// What each of `count` pastes read, in order.
fn pastes(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|place| format!("paste {place}").into_bytes())
        .collect()
}

/// Verifies: R22.64 (the coordinator's rulings of 2026-12-31: no client
/// gets another ended, and a program's share is its own over all its
/// connections). Technique: scenario, boundary -- its breaker is an asker's
/// share left out (`clients::passing::ASKER_PASSES`), or counted by
/// connection, with which the second connection's pastes wait too.
/// Oracle: the source's `send`s; what each receiver reads.
///
/// One program -- the test's process -- asks the clipboard of a source
/// whose client reads nothing over two connections, again and again, past
/// what ends a client: [`ASKER_PASSES`] of its first connection's pastes
/// wait, every one after, of either connection, is refused -- its pipe
/// reads the data's end at once --, and the source's client is not ended.
/// A third program's paste waits beside them, and once the source reads,
/// it is asked for each waiting, and the third program reads what it
/// wrote.
#[test]
fn one_program_flooding_a_source_over_its_connections_is_refused_and_ends_no_one() {
    let mut world = World::through_clients();
    let (source, _ours) = unreading_source(&mut world);
    let (mut first, offer, _first_devices) = focused_neighbour(&mut world, Access::Public);
    let mut waiting: Vec<_> = (0..ASKER_PASSES)
        .map(|_| pasting(&mut world, &mut first, &offer))
        .collect();
    assert!(waiting.iter().all(|reader| !ended_at_once(reader)));
    let (mut second, offer, _second_devices) = focused_neighbour(&mut world, Access::Public);
    for _ in 0..=HELD_PASSES {
        let refused = pasting(&mut world, &mut second, &offer);
        assert!(ended_at_once(&refused), "refused past its program's share");
    }
    assert_eq!(world.take_dropped(), [], "the source's client lives");
    let (mut third, their_offer, _third_devices) =
        focused_neighbour(&mut world, paster_instance("third"));
    waiting.push(pasting(&mut world, &mut third, &their_offer));
    assert_eq!(
        each_send_answered(&mut world, &source, waiting),
        pastes(ASKER_PASSES + 1)
    );
    world.assert_neighbour_served(&mut first.neighbour);
    world.assert_neighbour_served(&mut second.neighbour);
    world.assert_neighbour_served(&mut third.neighbour);
    assert_eq!(world.take_dropped(), [], "no client ended");
}

/// Verifies: R22.64 (the coordinator's ruling of 2026-12-31: no client
/// gets another ended). Technique: scenario, boundary -- its breaker is the
/// bound of all askers left out (`clients::passing::ASKED_PASSES`), with
/// which the last program's pastes wait. Oracle: the source's `send`s; what
/// each receiver reads.
///
/// Several programs -- sandboxed apps' instances -- ask the clipboard of a
/// source whose client reads nothing, each its share, [`ASKER_PASSES`]:
/// those of the first [`ASKED_PASSES`] wait, the last program's are
/// refused, and the source's client is not ended. Once it reads, it is
/// asked for each waiting; the last program's paste asked again arrives.
#[test]
fn several_programs_asking_a_source_that_reads_nothing_share_one_bound_and_end_no_one() {
    let mut world = World::through_clients();
    let (source, _ours) = unreading_source(&mut world);
    let mut waiting = Vec::new();
    let mut askers = Vec::new();
    for asking in 0..ASKED_PASSES / ASKER_PASSES {
        let (mut asker, offer, devices) =
            focused_neighbour(&mut world, paster_instance(&asking.to_string()));
        for _ in 0..ASKER_PASSES {
            let reader = pasting(&mut world, &mut asker, &offer);
            assert!(!ended_at_once(&reader), "within its share and the bound");
            waiting.push(reader);
        }
        askers.push((asker, devices));
    }
    let (mut last, offer, _last_devices) = focused_neighbour(&mut world, paster_instance("last"));
    for _ in 0..ASKER_PASSES {
        let refused = pasting(&mut world, &mut last, &offer);
        assert!(ended_at_once(&refused), "refused past the bound of all");
    }
    assert_eq!(world.take_dropped(), [], "the source's client lives");
    assert_eq!(
        each_send_answered(&mut world, &source, waiting),
        pastes(ASKED_PASSES)
    );
    let again = pasting(&mut world, &mut last, &offer);
    assert_eq!(
        each_send_answered(&mut world, &source, vec![again]),
        pastes(1)
    );
    for (asker, _) in &mut askers {
        world.assert_neighbour_served(&mut asker.neighbour);
    }
    world.assert_neighbour_served(&mut last.neighbour);
    assert_eq!(world.take_dropped(), [], "no client ended");
}

/// Verifies: R22.64. Technique: fault-injection. Oracle: unix(7),
/// `ETOOMANYREFS`; measurement 0497.
///
/// The compositor survives a send of its the kernel refuses: with its
/// user's descriptors in flight past its soft limit of open files -- a
/// sender of this process's refused, which the test asks first -- the
/// `send` that carries the receiver's descriptor to the source cannot be
/// passed. The display's flush of every client goes on, serving every
/// client; the source's events wait, and once the count falls the `send`
/// passes, and the receiver reads what the source wrote. The test runs as
/// a kernel user of its own, whose count no other test meets.
#[test]
fn a_descriptor_the_kernel_refuses_to_pass_waits_and_the_compositor_serves_on() {
    if !kernel_user::entered(
        "a_descriptor_the_kernel_refuses_to_pass_waits_and_the_compositor_serves_on",
    )
    .unwrap_or_else(|failed| panic!("{}", atomos_error::said(&failed)))
    {
        return;
    }
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let _ = world.heard();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered to the client with the focus");
    // The receiver's descriptor is on its way to the compositor before the
    // count passes the process's limit: only the compositor's own send is
    // refused.
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    theirs.neighbour.sent();
    drop(writer);
    let in_flight = refused_in_flight();
    let refused = source_events(world.heard(), &source.id());
    assert!(refused.is_empty(), "passed past the count: {refused:?}");
    world.assert_neighbour_served(&mut theirs.neighbour);
    world.assert_served();
    drop(in_flight);
    let mut sends = source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "one send for one receive: {sends:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the source was asked to send");
    };
    assert_eq!(mime_type, "text/plain");
    write_and_close(fd, b"copied text");
    assert_eq!(read_all(reader), b"copied text");
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.64. Technique: fault-injection, state-transition. Oracle:
/// unix(7), `ETOOMANYREFS`; the backend's flush and Linux's
/// `unix_writable`.
///
/// A connection whose waiting descriptors the kernel refuses is no
/// connection that takes nothing any more: with its user's descriptors in
/// flight past the compositor's soft limit, the source's `send`, which
/// carries the receiver's descriptor, cannot be passed, and the look at the
/// source's room -- as the compositor looks before it tells a part of the
/// shell its next piece -- finds none, ends nothing, and does not await
/// room its socket has but cannot use, so that the loop is not woken for
/// it again and again; once the count falls, the next look passes what
/// waited and finds room. Its breaker: the client ended at the refused
/// flush, as one whose peer shut its reading is. The test runs as a kernel
/// user of its own, whose count no other test meets.
#[test]
fn a_connection_the_kernel_refuses_descriptors_is_kept_unawaited_and_passes_them_after() {
    if !kernel_user::entered(
        "a_connection_the_kernel_refuses_descriptors_is_kept_unawaited_and_passes_them_after",
    )
    .unwrap_or_else(|failed| panic!("{}", atomos_error::said(&failed)))
    {
        return;
    }
    let mut world = World::through_clients();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let _ = world.heard();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered to the client with the focus");
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    theirs.neighbour.sent();
    drop(writer);
    let in_flight = refused_in_flight();
    let refused = source_events(world.heard(), &source.id());
    assert!(refused.is_empty(), "passed past the count: {refused:?}");
    assert_eq!(
        world.room(),
        (0, false),
        "a connection the kernel refuses has no room and wakes nothing"
    );
    assert_eq!(world.take_dropped(), [], "no client ended for the count");
    drop(in_flight);
    let (room, woken) = world.room();
    assert!(
        room > 0 && woken,
        "the count fallen, the send passed and room found: {room}, {woken}"
    );
    let mut sends = source_events(world.heard(), &source.id());
    assert_eq!(sends.len(), 1, "one send for one receive: {sends:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the source was asked to send");
    };
    assert_eq!(mime_type, "text/plain");
    write_and_close(fd, b"copied text");
    assert_eq!(read_all(reader), b"copied text");
    world.assert_neighbour_served(&mut theirs.neighbour);
    assert_eq!(world.take_dropped(), [], "no client ended");
}

/// The compositor's soft limit of open files in the tests whose sends the
/// kernel refuses: systemd's default, below which nothing the test holds
/// lies.
const SOFT_LIMIT: u64 = 1_024;

/// Descriptors held in flight past [`SOFT_LIMIT`], and this process's soft
/// limit lowered to it, so that the kernel refuses this process a
/// descriptor now, the compositor's sends among them -- asked of a send of
/// its own first. In a process of a kernel user of its own
/// ([`kernel_user::entered`]); the hoard ends with what is given back.
fn refused_in_flight() -> kernel_user::InFlight {
    let in_flight = kernel_user::in_flight(SOFT_LIMIT).expect("in flight past the limit");
    let ceiling =
        atomos_syscall_process::limit::getrlimit(atomos_syscall_process::limit::Resource::Nofile)
            .expect("the limit")
            .maximum;
    atomos_syscall_process::limit::setrlimit(
        atomos_syscall_process::limit::Resource::Nofile,
        atomos_syscall_process::limit::Rlimit {
            current: Some(SOFT_LIMIT),
            maximum: ceiling,
        },
    )
    .expect("the soft limit lowered");
    let (probe, _unread) = atomos_syscall::net::socketpair(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a pair");
    let null = std::fs::File::open("/dev/null").expect("/dev/null");
    assert_eq!(
        atomos_syscall::net::sendmsg(
            &probe,
            b"x",
            &[null.as_fd()],
            atomos_syscall::net::SendFlags::NOSIGNAL
        )
        .err(),
        Some(atomos_syscall_process::Errno::TOOMANYREFS)
    );
    in_flight
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// A breaker of the claim that a selection goes to the focused client
/// alone: a client with a device listening, without the focus, hears of no
/// selection however often it changes -- it would, were offers sent to
/// every device.
#[test]
fn a_client_without_the_keyboard_s_focus_is_offered_no_selection() {
    let mut world = World::new();
    let ours = world.devices();
    let mut theirs = world.seated_neighbour();
    let _their_devices = world.neighbour_devices(&mut theirs);
    let _focused = world.focus_ours();
    let first = copied(&mut world, &ours.manager, &ours.device);
    let second = copied(&mut world, &ours.manager, &ours.device);
    first.destroy();
    second.destroy();
    world.pump();
    assert_eq!(
        transfer_events(&world.neighbour_heard(&mut theirs.neighbour)),
        0
    );
    // The focused client was told each change on its own device.
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), Some(Selected::Nothing));
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// `wl_data_source.cancelled`: "the data source has been replaced by
/// another data source"; the new selection is offered at once to the
/// client with the focus.
#[test]
fn a_new_selection_cancels_the_old_source_and_is_offered_at_once() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let first = copied(&mut world, &ours.manager, &ours.device);
    let heard = world.heard();
    assert!(
        selection_of(&heard, &ours.device)
            .and_then(Selected::offer)
            .is_some()
    );
    let second = ours.manager.create_data_source(&world.queue(), ());
    second.offer("image/png".to_owned());
    ours.device.set_selection(Some(&second), world.input());
    let heard = world.heard();
    let offer = selection_of(&heard, &ours.device)
        .and_then(Selected::offer)
        .expect("the new selection offered");
    assert_eq!(offered_types(&heard, &offer.id()), ["image/png"]);
    assert!(matches!(
        &source_events(heard, &first.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
    // The same source again replaces nothing.
    ours.device.set_selection(Some(&second), world.input());
    let heard = world.heard();
    assert!(source_events(heard, &second.id()).is_empty());
    // None unsets it, cancelling the source.
    ours.device.set_selection(None, world.input());
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), Some(Selected::Nothing));
    assert!(matches!(
        &source_events(heard, &second.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
}

/// Verifies: R22.37. Technique: decision-table. Oracle: specification.
///
/// A selection is set only where all four hold: the client has the
/// keyboard's focus, the compositor grants its serial as the client's own
/// input, the serial is one handed out, and it is no older than the
/// selection's. Each rule with one condition false leaves the selection as
/// it was and tells the source refused `cancelled`, unless it is the
/// selection's own; the compositor is asked with the requesting client and
/// its serial.
#[test]
fn a_selection_is_set_only_by_the_focused_client_for_its_own_handed_out_and_newer_input() {
    let mut world = World::new();
    let ours = world.devices();
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let _focused = world.focus_ours();
    let source = ours.manager.create_data_source(&world.queue(), ());
    source.offer("text/plain".to_owned());
    // Not granted.
    world.server.grants = Grants::Nothing;
    let refused = world.input();
    ours.device.set_selection(Some(&source), refused);
    world.pump();
    assert_eq!(
        world.server.selection_grants.borrow().last(),
        Some(&(world.client.id(), serial(refused)))
    );
    world.server.grants = Grants::Input;
    // A serial the compositor never handed out.
    ours.device.set_selection(Some(&source), world.unissued());
    // Without the focus: the neighbour asks for its own source.
    let theirs_source = their_devices
        .manager
        .create_data_source(&theirs.neighbour.queue(), ());
    their_devices
        .device
        .set_selection(Some(&theirs_source), world.input());
    assert!(matches!(
        &source_events(
            world.neighbour_heard(&mut theirs.neighbour),
            &theirs_source.id()
        )[..],
        [wl_data_source::Event::Cancelled]
    ));
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), None, "nothing set");
    // Each source refused is told so, once a request.
    assert!(matches!(
        &source_events(heard, &source.id())[..],
        [
            wl_data_source::Event::Cancelled,
            wl_data_source::Event::Cancelled
        ]
    ));
    // Granted, focused, handed out: set.
    let newer = world.input();
    let older = world.input().wrapping_sub(2);
    ours.device.set_selection(Some(&source), newer);
    assert!(
        selection_of(&world.heard(), &ours.device)
            .and_then(Selected::offer)
            .is_some()
    );
    // Older than the selection's own serial: never applied after it, the
    // source refused cancelled, the selection's own not.
    let other = ours.manager.create_data_source(&world.queue(), ());
    ours.device.set_selection(Some(&other), older);
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), None);
    let (selected, refused): (Vec<_>, Vec<_>) = heard
        .into_iter()
        .partition(|event| matches!(event, Event::DataSource(id, _) if *id == source.id()));
    assert!(selected.is_empty(), "the selection's source not cancelled");
    assert!(matches!(
        &source_events(refused, &other.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
    // The selection's own source asked for again with an older serial:
    // refused, and still the selection.
    ours.device.set_selection(Some(&source), older);
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), None);
    assert!(
        source_events(heard, &source.id()).is_empty(),
        "the selection's source not cancelled"
    );
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The selection's source destroyed, or its client gone: there is no
/// selection, and the client with the focus is told so
/// (`selection(null)`).
#[test]
fn the_selection_goes_with_its_source_and_with_its_client() {
    let mut world = World::new();
    let ours = world.devices();
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    source.destroy();
    assert_eq!(
        selection_of(&world.heard(), &ours.device),
        Some(Selected::Nothing)
    );
    // The neighbour copies, and the focus comes back to the world's client.
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let theirs_source = their_devices
        .manager
        .create_data_source(&theirs.neighbour.queue(), ());
    theirs_source.offer("text/plain".to_owned());
    their_devices
        .device
        .set_selection(Some(&theirs_source), world.input());
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    let (_focused, heard) = world.focus_ours_hearing();
    assert!(
        selection_of(&heard, &ours.device)
            .and_then(Selected::offer)
            .is_some()
    );
    // The neighbour's client ends.
    let gone = theirs.neighbour.client.clone();
    world.handle().backend_handle().kill_client(
        &gone.id(),
        atomos_wayland_server::DisconnectReason::ConnectionClosed,
    );
    // A request of the world's own, so that the display dispatches and lets
    // the ended client go, its objects destroyed.
    let _ = world.surface();
    assert_eq!(
        selection_of(&world.heard(), &ours.device),
        Some(Selected::Nothing)
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// `zwp_primary_selection_device_v1.selection`, as `wl_data_device`'s:
/// the offer "is valid until a new offer or NULL is received or until the
/// client loses keyboard focus". A `receive` on an offer past either asks
/// nothing of the source, and the receiver's pipe reads its end: the
/// compositor closed its copy.
#[test]
fn an_offer_kept_past_the_focus_or_the_selection_asks_nothing_of_the_source() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let mut theirs = world.seated_neighbour();
    let their_devices = world.neighbour_devices(&mut theirs);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&theirs.surface_on_server));
    let heard = world.neighbour_heard(&mut theirs.neighbour);
    let offer = selection_of(&heard, &their_devices.device)
        .and_then(Selected::offer)
        .expect("offered");
    // A mime type the source never offered is not asked for.
    let (reader, writer) = pipe();
    offer.receive("image/png".to_owned(), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    assert!(source_events(world.heard(), &source.id()).is_empty());
    assert_eq!(read_all(reader), b"");
    // The focus gone back: the neighbour's offer is inert.
    let _focused = world.focus_ours();
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    let _ = world.neighbour_heard(&mut theirs.neighbour);
    assert!(source_events(world.heard(), &source.id()).is_empty());
    assert_eq!(read_all(reader), b"");
    world.assert_neighbour_served(&mut theirs.neighbour);
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// A device made while its client has the focus is offered the selection
/// at once; a focus moved between two surfaces of one client offers
/// nothing anew, as wayland.xml's `selection` says.
#[test]
fn a_device_made_with_the_focus_is_offered_at_once_and_a_surface_of_the_same_client_changes_nothing()
 {
    let mut world = World::new();
    let ours = world.devices();
    let focused = world.focus_ours();
    let _source = copied(&mut world, &ours.manager, &ours.device);
    let _ = world.heard();
    let second = ours
        .manager
        .get_data_device(&world.seat, &world.queue(), ());
    assert!(
        selection_of(&world.heard(), &second)
            .and_then(Selected::offer)
            .is_some()
    );
    let other = world.surface();
    let other: ServerSurface = world.on_server(&other);
    world.server.seat.set_keyboard_focus(Some(&other));
    assert_eq!(transfer_events(&world.heard()), 0);
    // The focus gone from the client: its clipboard devices hear nothing,
    // as wayland.xml asks nothing; its primary selection is told none.
    world.server.seat.set_keyboard_focus(Some(&focused));
    world.server.seat.set_keyboard_focus(None);
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), None, "{heard:?}");
    assert_eq!(selection_of(&heard, &second), None, "{heard:?}");
    assert_eq!(
        primary_selection_of(&heard, &ours.primary),
        Some(Selected::Nothing)
    );
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// Decision 0303, item 4: the lock screen is offered no selection,
/// whatever it has the focus of; a sandboxed client is offered as any
/// other (the access partitions: public, sandboxed, the lock's role).
#[test]
fn the_lock_screen_is_offered_no_selection_and_a_sandboxed_client_is_offered_as_any() {
    for (access, offered) in partitions() {
        let mut world = World::<Harness>::served_as(access.clone());
        let ours = world.devices();
        let mut copier = world.seated_neighbour();
        let copier_devices = world.neighbour_devices(&mut copier);
        world
            .server
            .seat
            .set_keyboard_focus(Some(&copier.surface_on_server));
        let source = copier_devices
            .manager
            .create_data_source(&copier.neighbour.queue(), ());
        source.offer("text/plain".to_owned());
        copier_devices
            .device
            .set_selection(Some(&source), world.input());
        let _ = world.neighbour_heard(&mut copier.neighbour);
        let _ = world.heard();
        let (_focused, heard) = world.focus_ours_hearing();
        assert_eq!(
            selection_of(&heard, &ours.device)
                .and_then(Selected::offer)
                .is_some(),
            offered,
            "{access:?}: {heard:?}"
        );
        world.assert_served();
    }
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// The same partition with the client as the source: a sandboxed client's
/// copy, for its own input with the focus, is offered to the client the
/// focus goes to next as a public client's is; the lock screen's is never
/// set, as it never has the focus the selections are offered to.
#[test]
fn a_sandboxed_client_s_copy_is_offered_as_any_and_the_lock_screen_s_never() {
    for (access, offered) in partitions() {
        let mut world = World::<Harness>::served_as(access.clone());
        let ours = world.devices();
        let _focused = world.focus_ours();
        let _source = copied(&mut world, &ours.manager, &ours.device);
        let mut theirs = world.seated_neighbour();
        let their_devices = world.neighbour_devices(&mut theirs);
        let _ = world.neighbour_heard(&mut theirs.neighbour);
        world
            .server
            .seat
            .set_keyboard_focus(Some(&theirs.surface_on_server));
        let heard = world.neighbour_heard(&mut theirs.neighbour);
        assert_eq!(
            selection_of(&heard, &their_devices.device)
                .and_then(Selected::offer)
                .is_some(),
            offered,
            "{access:?}: {heard:?}"
        );
    }
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A compositor that grants no input offers nothing: the request is taken
/// and the client served.
#[test]
fn a_compositor_that_grants_nothing_sets_no_selection() {
    let mut world = World::<Quiet>::served();
    let manager: WlDataDeviceManager = world.bind(3);
    let device = manager.get_data_device(&world.seat, &world.queue(), ());
    let surface = world.surface();
    let ours: ServerSurface = world.on_server(&surface);
    world.server.seat.set_keyboard_focus(Some(&ours));
    // The focus offers what there is: no selection.
    assert_eq!(
        selection_of(&world.heard(), &device),
        Some(Selected::Nothing)
    );
    let source = manager.create_data_source(&world.queue(), ());
    device.set_selection(Some(&source), 1);
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &device), None);
    world.assert_served();
}

/// Verifies: R22.36, R22.37. Technique: state-transition. Oracle: specification (decision 0303, items 1 and 5).
///
/// The seat's selections unset, as the compositor unsets them when the
/// session locks: both sources told `cancelled`, the client with the focus
/// told there is none of either, and an offer it took before reads nothing
/// though its client keeps the focus, its source asked nothing. Unset again
/// with no selection, no one is told anything; and the selection's serial
/// stays, so a request older than it is still refused.
#[test]
fn the_selections_unset_cancel_both_sources_tell_the_focused_client_none_and_leave_offers_inert() {
    let mut world = World::new();
    let ours = world.devices();
    let _focused = world.focus_ours();
    let source = copied(&mut world, &ours.manager, &ours.device);
    let primary = ours.primary_manager.create_source(&world.queue(), ());
    primary.offer(common::wire("text/plain"));
    let set = world.input();
    ours.primary.set_selection(Some(&primary), set);
    let heard = world.heard();
    let offer = selection_of(&heard, &ours.device)
        .and_then(Selected::offer)
        .expect("the clipboard offered");
    let primary_offer = primary_selection_of(&heard, &ours.primary)
        .and_then(Selected::offer)
        .expect("the primary selection offered");
    world.server.seat.unset_selections();
    let heard = world.heard();
    assert_eq!(selection_of(&heard, &ours.device), Some(Selected::Nothing));
    assert_eq!(
        primary_selection_of(&heard, &ours.primary),
        Some(Selected::Nothing)
    );
    let (clipboard_heard, primary_heard): (Vec<_>, Vec<_>) = heard
        .into_iter()
        .partition(|event| matches!(event, Event::DataSource(..)));
    assert!(matches!(
        &source_events(clipboard_heard, &source.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
    assert!(matches!(
        &primary_source_events(primary_heard, &primary.id())[..],
        [zwp_primary_selection_source_v1::Event::Cancelled]
    ));
    // The offers taken before: inert.
    let (reader, writer) = pipe();
    offer.receive("text/plain".to_owned(), writer.as_fd());
    drop(writer);
    let (primary_reader, primary_writer) = pipe();
    primary_offer.receive(common::wire("text/plain"), primary_writer.as_fd());
    drop(primary_writer);
    world.assert_served();
    assert_eq!(transfer_events(&world.heard()), 0, "the sources asked");
    assert_eq!(read_all(reader), b"");
    assert_eq!(read_all(primary_reader), b"");
    // Nothing to unset: no one is told anything.
    world.server.seat.unset_selections();
    assert_eq!(transfer_events(&world.heard()), 0);
    // A request older than the serial the primary selection was set with:
    // refused, its source cancelled.
    let older = ours.primary_manager.create_source(&world.queue(), ());
    ours.primary
        .set_selection(Some(&older), set.wrapping_sub(1));
    let heard = world.heard();
    assert_eq!(primary_selection_of(&heard, &ours.primary), None);
    assert!(matches!(
        &primary_source_events(heard, &older.id())[..],
        [zwp_primary_selection_source_v1::Event::Cancelled]
    ));
}

/// Verifies: R22.37. Technique: partition, boundary. Oracle: specification.
///
/// wayland.xml's `wl_data_source.cancelled`: for a source of version 2 or
/// older it "will only be emitted if the data source was replaced by
/// another data source". A refused request's source of version 2 is told
/// nothing; one of version 3, the boundary, is told `cancelled`.
#[test]
fn a_refused_source_is_told_cancelled_from_version_three_and_nothing_before() {
    for (version, told) in [(2, false), (3, true)] {
        let mut world = World::new();
        let ours = world.devices_at(version);
        let _focused = world.focus_ours();
        let source = ours.manager.create_data_source(&world.queue(), ());
        source.offer("text/plain".to_owned());
        ours.device.set_selection(Some(&source), world.unissued());
        let heard = world.heard();
        assert_eq!(
            selection_of(&heard, &ours.device),
            None,
            "version {version}"
        );
        let events = source_events(heard, &source.id());
        assert_eq!(events.len(), usize::from(told), "version {version}");
        assert!(
            events
                .iter()
                .all(|event| matches!(event, wl_data_source::Event::Cancelled)),
            "version {version}"
        );
        world.assert_served();
    }
}
