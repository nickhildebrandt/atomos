// SPDX-License-Identifier: Apache-2.0

//! `atomos_clipboard_history_v1` over the wire: what was copied stays the
//! selection after its program closes, served by the clipboard history's
//! stand-in (D-20261224-1413-13; roadmap M22.161; rules R22.37). The
//! world's own client plays the clipboard history's role; the program
//! that copies is a public neighbour with the keyboard's focus. The oracle
//! is atomos-clipboard-history-v1.xml's text.

mod common;

use std::os::fd::AsFd as _;

use atomos_wayland::clipboard_history::CLIPBOARD_HISTORY_VERSION;
use atomos_wayland::selection::SECRET_MARK;
use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1::{
    self, AtomosClipboardHistoryV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_offer_v1::ExtDataControlOfferV1;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1::{
    self, ExtDataControlSourceV1,
};
use wayland_client::Proxy as _;
use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_data_device;
use wayland_client::protocol::wl_data_source::WlDataSource;

use common::client::Event;
use common::history::{History, TEXT, control_source, history_and_copier, neighbour_copied};
use common::server::{Field, Server};
use common::transfer::{
    Devices, Selected, Which, control_source_events, controlled_of, device_events, offered_types,
    pipe, primary_selection_of, read_all, selection_of, write_and_close,
};
use common::{Seated, World};

/// `atomos_clipboard_history_v1.error.used_source`.
const KEEP_USED_SOURCE: u32 = 0;
/// `ext_data_control_device_v1.error.used_source`.
const SET_USED_SOURCE: u32 = 1;
/// `ext_data_control_source_v1.error.invalid_offer`.
const INVALID_OFFER: u32 = 1;

/// The history and the copier, with the history's own global bound.
struct StandingIn {
    world: World,
    history: History,
    keeper: AtomosClipboardHistoryV1,
    copier: Seated,
    devices: Devices,
}

/// The history and the copier, the history's global bound.
fn kept_world() -> StandingIn {
    let (mut world, history, copier, devices) = history_and_copier();
    let keeper: AtomosClipboardHistoryV1 = world.bind(CLIPBOARD_HISTORY_VERSION);
    StandingIn {
        world,
        history,
        keeper,
        copier,
        devices,
    }
}

impl StandingIn {
    /// The copier copies [`TEXT`]: its source, and the offer the history
    /// is told of it.
    fn copied(&mut self) -> (WlDataSource, ExtDataControlOfferV1) {
        let source = neighbour_copied(&mut self.world, &mut self.copier, &self.devices, &[TEXT]);
        let offer = controlled_of(&self.world.heard(), &self.history.device, Which::Clipboard)
            .and_then(Selected::offer)
            .expect("the copy told to the history");
        (source, offer)
    }

    /// A source of the history's offering [`TEXT`], given to keep for the
    /// selection `offer` is of: the source, and what it was told at once.
    fn keep(
        &mut self,
        offer: &ExtDataControlOfferV1,
    ) -> (
        ExtDataControlSourceV1,
        Vec<ext_data_control_source_v1::Event>,
    ) {
        let stand_in = control_source(&mut self.world, &self.history);
        self.keeper.keep(offer, &stand_in);
        let told = control_source_events(self.world.heard(), &stand_in.id());
        (stand_in, told)
    }

    /// What the copier heard since it was last asked.
    fn pasted(&mut self) -> Vec<Event> {
        self.world.neighbour_heard(&mut self.copier.neighbour)
    }
}

/// Whether `events` hold `cancelled` alone.
fn only_cancelled(events: &[ext_data_control_source_v1::Event]) -> bool {
    matches!(events, [ext_data_control_source_v1::Event::Cancelled])
}

/// Where among `events` the history's `keeper` was told `kept` of
/// `stand_in`.
fn kept_at(events: &[Event], stand_in: &ObjectId) -> Option<usize> {
    events.iter().position(|event| {
        matches!(
            event,
            Event::History(_, atomos_clipboard_history_v1::Event::Kept { source })
                if source.id() == *stand_in
        )
    })
}

/// Where among `events` the data-control `device` was first told the
/// clipboard.
fn told_at(events: &[Event], device: &ObjectId) -> Option<usize> {
    events.iter().position(|event| {
        matches!(
            event,
            Event::ControlDevice(id, ext_data_control_device_v1::Event::Selection { .. })
                if id == device
        )
    })
}

/// Verifies: D-20261224-1413-13.
///
/// D-20261224-1413-13 (copied text stays after its program is
/// closed); R22.37. Technique: state-transition. Oracle: specification
/// (atomos-clipboard-history-v1.xml's `keep` and `kept`).
///
/// The history keeps a stand-in for the copier's copy; the copier's source
/// goes, as it does when its program closes. In that step the stand-in is
/// the clipboard: the client with the focus is told its offer -- never
/// that there is none -- and reads the text from the history's source;
/// the history is told `kept` before its device is told the clipboard
/// anew, so it knows the offer it is then told is its own.
#[test]
fn a_kept_copy_is_the_clipboard_in_the_step_its_source_goes() {
    let mut kept = kept_world();
    let (copied, offer) = kept.copied();
    let (stand_in, told) = kept.keep(&offer);
    assert!(told.is_empty(), "the stand-in was told {told:?}");
    let _ = kept.pasted();
    copied.destroy();
    kept.world.pump();
    let pasted = kept.pasted();
    let selections: Vec<_> = device_events(&pasted, &kept.devices.device)
        .into_iter()
        .filter(|event| matches!(event, wl_data_device::Event::Selection { .. }))
        .collect();
    assert_eq!(selections.len(), 1, "{pasted:?}");
    let offer = selection_of(&pasted, &kept.devices.device)
        .and_then(Selected::offer)
        .expect("the stand-in offered in the copy's place");
    assert_eq!(offered_types(&pasted, &offer.id()), [TEXT]);
    let heard = kept.world.heard();
    let (kept_at, told_at) = (
        kept_at(&heard, &stand_in.id()).expect("kept told"),
        told_at(&heard, &kept.history.device.id()).expect("the device told"),
    );
    assert!(kept_at < told_at, "{heard:?}");
    assert!(
        controlled_of(&heard, &kept.history.device, Which::Clipboard)
            .and_then(Selected::offer)
            .is_some()
    );
    // The paste reads from the history's source.
    let (reader, writer) = pipe();
    offer.receive(TEXT.to_owned(), writer.as_fd());
    drop(writer);
    let _ = kept.pasted();
    let mut sends = control_source_events(kept.world.heard(), &stand_in.id());
    let Some(ext_data_control_source_v1::Event::Send { mime_type, fd }) = sends.pop() else {
        panic!("the stand-in was asked to send");
    };
    assert_eq!(String::from(mime_type), TEXT);
    write_and_close(fd, b"kept text");
    assert_eq!(read_all(reader), b"kept text");
    // Now the clipboard's source, the stand-in goes as any source does.
    stand_in.destroy();
    kept.world.pump();
    assert_eq!(
        selection_of(&kept.pasted(), &kept.devices.device),
        Some(Selected::Nothing)
    );
    kept.world.assert_served();
}

/// Verifies: D-20261224-1413-13.
///
/// D-20261224-1413-13; decision 0303, items 1, 3 and 7 (the
/// lock empties the clipboard, a secret is never kept). Technique:
/// partition of every other change of the selection, state-transition.
/// Oracle: specification (atomos-clipboard-history-v1.xml's `keep`: "Once
/// the selection changes in any other way ... the stand-in is told
/// cancelled").
///
/// A new copy, a clear, the lock, a mark of a secret offered late, the
/// history's own choice, the history's object destroyed and the copy set
/// again from a sensitive field each end the
/// stand-in -- told `cancelled` before the history's device is told the
/// change, so that it lets go of what it read first --, and the copier's
/// source going afterwards leaves no stand-in to take its place.
#[test]
fn a_stand_in_ends_at_every_other_change_of_its_selection() {
    type Change = fn(&mut StandingIn, &WlDataSource);
    let changes: [(&str, Change); 7] = [
        ("a new copy", |kept, _| {
            let _ = neighbour_copied(&mut kept.world, &mut kept.copier, &kept.devices, &[TEXT]);
        }),
        ("a clear", |kept, _| {
            kept.devices.device.set_selection(None, kept.world.input());
        }),
        ("the lock", |kept, _| {
            kept.world.server.seat.unset_selections();
        }),
        ("a late mark", |_, copied| {
            copied.offer(SECRET_MARK.to_owned());
        }),
        ("the history's choice", |kept, _| {
            let chosen = control_source(&mut kept.world, &kept.history);
            kept.history.device.set_selection(Some(&chosen));
        }),
        ("the history's object destroyed", |kept, _| {
            kept.keeper.destroy();
        }),
        (
            "the copy set again from a sensitive field",
            |kept, copied| {
                kept.world.server.field = Field::Sensitive;
                kept.devices
                    .device
                    .set_selection(Some(copied), kept.world.input());
            },
        ),
    ];
    for (change, made) in changes {
        let mut kept = kept_world();
        let (copied, offer) = kept.copied();
        let (stand_in, _) = kept.keep(&offer);
        let _ = kept.pasted();
        made(&mut kept, &copied);
        kept.world.pump();
        let _ = kept.pasted();
        let heard = kept.world.heard();
        let cancelled_at = heard.iter().position(|event| {
            matches!(
                event,
                Event::ControlSource(id, ext_data_control_source_v1::Event::Cancelled)
                    if *id == stand_in.id()
            )
        });
        let cancelled_at = cancelled_at.unwrap_or_else(|| panic!("{change}: {heard:?}"));
        if let Some(told_at) = told_at(&heard, &kept.history.device.id()) {
            assert!(cancelled_at < told_at, "{change}: {heard:?}");
        }
        // The copier's source goes: nothing stands in for it.
        copied.destroy();
        kept.world.pump();
        let heard = kept.world.heard();
        assert_eq!(kept_at(&heard, &stand_in.id()), None, "{change}: {heard:?}");
        kept.world.assert_served();
    }
}

/// Verifies: D-20261224-1413-13.
///
/// D-20261224-1413-13; decision 0303, item 7. Technique:
/// partition. Oracle: specification ("Where that selection is no longer
/// the one offer was made of, or it is marked sensitive, or it is not the
/// clipboard, source is told cancelled at once").
///
/// A stand-in given for a copy replaced since, marked a secret since, or
/// for the primary selection -- what was selected, never what was copied
/// -- is told `cancelled` at once and keeps nothing.
#[test]
fn a_stand_in_for_a_copy_replaced_or_marked_since_or_selected_is_cancelled_at_once() {
    // Replaced since.
    let mut kept = kept_world();
    let (_, offer) = kept.copied();
    let (newer, _) = kept.copied();
    let (_, told) = kept.keep(&offer);
    assert!(only_cancelled(&told), "{told:?}");
    newer.destroy();
    kept.world.pump();
    assert_eq!(
        selection_of(&kept.pasted(), &kept.devices.device),
        Some(Selected::Nothing)
    );
    // Marked since.
    let mut kept = kept_world();
    let (copied, offer) = kept.copied();
    copied.offer(SECRET_MARK.to_owned());
    let _ = kept.pasted();
    let _ = kept.world.heard();
    let (_, told) = kept.keep(&offer);
    assert!(only_cancelled(&told), "{told:?}");
    kept.world.assert_served();
    // The primary selection.
    let mut kept = kept_world();
    let primary = kept
        .devices
        .primary_manager
        .create_source(&kept.copier.neighbour.queue(), ());
    primary.offer(common::wire(TEXT));
    kept.devices
        .primary
        .set_selection(Some(&primary), kept.world.input());
    let _ = kept.pasted();
    let offer = controlled_of(&kept.world.heard(), &kept.history.device, Which::Primary)
        .and_then(Selected::offer)
        .expect("the primary selection told");
    let (stand_in, told) = kept.keep(&offer);
    assert!(only_cancelled(&told), "{told:?}");
    primary.destroy();
    kept.world.pump();
    assert_eq!(
        primary_selection_of(&kept.pasted(), &kept.devices.primary),
        Some(Selected::Nothing)
    );
    assert_eq!(kept_at(&kept.world.heard(), &stand_in.id()), None);
    kept.world.assert_served();
}

/// Verifies: D-20261224-1413-13.
///
/// D-20261224-1413-13 as the coordinator ruled on 2026-12-27
/// (review 1, finding 1): the history stands in for the programs whose
/// secrets are marked, atomos's own, and not for Chromium, which marks
/// none (D-20261226-2101's condition unmet). Technique: partition of the
/// program that copied, as the compositor tells it
/// (`SelectionHandler::stands_in_for`). Oracle: specification.
///
/// A copy of a program the compositor tells as one whose copies go with
/// it -- as it tells Chromium -- is not stood in for: the stand-in is told
/// `cancelled` at once, and the copy goes with its program. The same
/// program's next copy, once the compositor tells it as atomos's own, stays;
/// one marked a secret never does
/// (`a_stand_in_for_a_copy_replaced_or_marked_since_or_selected_is_cancelled_at_once`).
#[test]
fn a_copy_of_a_program_whose_copies_go_with_it_is_not_stood_in_for() {
    // A program told apart, as Chromium.
    let mut kept = kept_world();
    let (copied, offer) = kept.copied();
    let apart = kept
        .world
        .server
        .selection_grants
        .borrow()
        .last()
        .map(|(client, _)| client.clone())
        .expect("the copier's copy granted");
    kept.world.server.unkept = Some(apart);
    let (stand_in, told) = kept.keep(&offer);
    assert!(only_cancelled(&told), "{told:?}");
    let _ = kept.pasted();
    copied.destroy();
    kept.world.pump();
    assert_eq!(
        selection_of(&kept.pasted(), &kept.devices.device),
        Some(Selected::Nothing)
    );
    assert_eq!(kept_at(&kept.world.heard(), &stand_in.id()), None);
    kept.world.assert_served();
    // The same copier, no longer told apart -- atomos's own --: its next
    // copy stays.
    kept.world.server.unkept = None;
    let (copied, offer) = kept.copied();
    let (stand_in, told) = kept.keep(&offer);
    assert!(told.is_empty(), "{told:?}");
    let _ = kept.pasted();
    copied.destroy();
    kept.world.pump();
    assert!(
        selection_of(&kept.pasted(), &kept.devices.device)
            .and_then(Selected::offer)
            .is_some()
    );
    assert!(kept_at(&kept.world.heard(), &stand_in.id()).is_some());
    kept.world.assert_served();
}

/// Verifies: atomos-clipboard-history-v1.xml's `used_source` and
/// data-control's `used_source` and `invalid_offer`. Technique: partition
/// of the ways a source is given twice. Oracle: specification.
///
/// A source is given once, to `keep` or to a `set_selection`, and offers
/// no type after it was kept: each second use ends the history's client
/// with its protocol's error.
#[test]
fn a_source_is_given_once_to_keep_or_to_a_selection() {
    // Kept twice.
    let mut kept = kept_world();
    let (_, offer) = kept.copied();
    let (stand_in, _) = kept.keep(&offer);
    kept.keeper.keep(&offer, &stand_in);
    let message = kept
        .world
        .assert_refused("atomos_clipboard_history_v1", KEEP_USED_SOURCE);
    assert!(message.contains("once"), "{message}");
    // Set, then kept.
    let mut kept = kept_world();
    let (_, offer) = kept.copied();
    let chosen = control_source(&mut kept.world, &kept.history);
    kept.history.device.set_selection(Some(&chosen));
    kept.world.pump();
    kept.keeper.keep(&offer, &chosen);
    let _ = kept
        .world
        .assert_refused("atomos_clipboard_history_v1", KEEP_USED_SOURCE);
    // Kept, then set.
    let mut kept = kept_world();
    let (_, offer) = kept.copied();
    let (stand_in, _) = kept.keep(&offer);
    kept.history.device.set_selection(Some(&stand_in));
    let _ = kept
        .world
        .assert_refused("ext_data_control_device_v1", SET_USED_SOURCE);
    // Kept, then a type offered.
    let mut kept = kept_world();
    let (_, offer) = kept.copied();
    let (stand_in, _) = kept.keep(&offer);
    stand_in.offer(common::wire("text/html"));
    let _ = kept
        .world
        .assert_refused("ext_data_control_source_v1", INVALID_OFFER);
}

/// Verifies: D-20261224-1413-13. Technique: state-transition. Oracle:
/// specification (a data-control source "may be destroyed at any time";
/// "A stand-in of the same selection given before is told cancelled").
///
/// A second stand-in given for the same copy ends the first; a stand-in
/// the history destroys is let go: the copier's source going after it
/// leaves no selection, and neither is told `kept`.
#[test]
fn a_stand_in_destroyed_or_given_again_is_let_go() {
    let mut kept = kept_world();
    let (copied, offer) = kept.copied();
    let (first, _) = kept.keep(&offer);
    let second = control_source(&mut kept.world, &kept.history);
    kept.keeper.keep(&offer, &second);
    let heard = kept.world.heard();
    let told = |source: &ExtDataControlSourceV1| {
        heard
            .iter()
            .filter(|event| matches!(event, Event::ControlSource(id, _) if *id == source.id()))
            .count()
    };
    assert_eq!((told(&first), told(&second)), (1, 0), "{heard:?}");
    assert!(
        heard.iter().any(|event| matches!(
            event,
            Event::ControlSource(id, ext_data_control_source_v1::Event::Cancelled)
                if *id == first.id()
        )),
        "{heard:?}"
    );
    second.destroy();
    kept.world.pump();
    let _ = kept.pasted();
    let _ = kept.world.heard();
    copied.destroy();
    kept.world.pump();
    assert_eq!(
        selection_of(&kept.pasted(), &kept.devices.device),
        Some(Selected::Nothing)
    );
    let heard = kept.world.heard();
    assert_eq!(kept_at(&heard, &first.id()), None, "{heard:?}");
    assert_eq!(kept_at(&heard, &second.id()), None, "{heard:?}");
    kept.world.assert_served();
}

/// Verifies: D-20261224-1413-13. Technique: state-transition -- the
/// history's object destroyed once the stand-in it gave was let go.
/// Oracle: specification (`destroy`: "Each stand-in given through this
/// object and not yet made the selection is told cancelled"; one destroyed
/// is none any more).
///
/// The stand-in is destroyed, then the history's object: the copier's copy
/// is still the clipboard, nobody is told a change, and its source going
/// afterwards leaves no selection.
#[test]
fn a_history_destroyed_after_its_stand_in_went_changes_nothing() {
    let mut kept = kept_world();
    let (copied, offer) = kept.copied();
    let (stand_in, _) = kept.keep(&offer);
    stand_in.destroy();
    kept.world.pump();
    let _ = kept.pasted();
    let _ = kept.world.heard();
    kept.keeper.destroy();
    kept.world.pump();
    assert_eq!(selection_of(&kept.pasted(), &kept.devices.device), None);
    let heard = kept.world.heard();
    assert_eq!(
        told_at(&heard, &kept.history.device.id()),
        None,
        "{heard:?}"
    );
    copied.destroy();
    kept.world.pump();
    assert_eq!(
        selection_of(&kept.pasted(), &kept.devices.device),
        Some(Selected::Nothing)
    );
    kept.world.assert_served();
}

/// Verifies: D-20261224-1413-13. Technique: state-transition -- the
/// seat's state let go (`SeatState`'s drop clears its selections) between
/// the copy told and its stand-in given; its global, which holds the seat
/// as long as the display is, stays. Oracle: specification ("Where that
/// selection is no longer the one offer was made of ... source is told
/// cancelled at once"): a seat let go holds no selection.
#[test]
fn a_stand_in_given_once_its_seat_was_let_go_is_cancelled_at_once() {
    let mut kept = kept_world();
    let (_copied, offer) = kept.copied();
    let handle = kept.world.handle();
    let serials = kept.world.server.serials.clone();
    kept.world.server.seat = common::server::seat::<Server>(&handle, serials);
    let _ = kept.world.heard();
    let (_, told) = kept.keep(&offer);
    assert!(only_cancelled(&told), "{told:?}");
    kept.world.assert_served();
}
