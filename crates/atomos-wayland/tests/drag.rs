// SPDX-License-Identifier: Apache-2.0

//! Drag and drop over the wire (`wl_data_device.start_drag` and what
//! follows it): a drag begun for the client's own press, its events sent
//! to the client of the surface under the pointer alone with an offer made
//! for it, version 3's negotiation of actions, the drop and the finish, and
//! every way a drag ends without one -- the target left, nothing accepted,
//! the source gone, the drag cancelled. The oracle is wayland.xml's text of
//! `wl_data_device`, `wl_data_offer` and `wl_data_source`.

mod common;

use std::os::fd::AsFd as _;

use atomos_wayland::access::Access;
use atomos_wayland::data_device::Dropped;
use atomos_wayland_harness::Grants;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::protocol::wl_data_device::{self, WlDataDevice};
use wayland_client::protocol::wl_data_device_manager::DndAction;
use wayland_client::protocol::wl_data_offer::{self, WlDataOffer};
use wayland_client::protocol::wl_data_source::{self, WlDataSource};
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Proxy as _, WEnum};

use common::client::Event;
use common::transfer::{
    Devices, Selected, device_events, offered_types, partitions, pipe, read_all, serial,
    source_events, transfer_events, write_and_close,
};
use common::{Seated, World};

/// `wl_data_device.error.role`.
const ROLE: u32 = 0;

/// `wl_data_offer.error`'s codes.
const INVALID_FINISH: u32 = 0;
const INVALID_ACTION_MASK: u32 = 1;
const INVALID_ACTION: u32 = 2;
const INVALID_OFFER: u32 = 3;

/// The time drag events are sent at, in milliseconds.
const TIME: u32 = 40;

/// A drag of the world's client and its target: the world's devices, a
/// source of `text/uri-list` taking copy and move, and a neighbour with
/// devices and a surface the drag may go over.
struct Dragging {
    world: World,
    ours: Devices,
    source: WlDataSource,
    origin: WlSurface,
    /// The serial of the press the drag was started for.
    press: u32,
    target: Seated,
    target_devices: Devices,
}

impl Dragging {
    /// A drag from a surface of the world's client, granted, with an icon,
    /// the target's client made but not yet under the pointer; both
    /// clients' data device managers bound at `version`, the source taking
    /// copy and move from version 3.
    fn started(version: u32) -> Self {
        Self::started_with(version, DndAction::Copy | DndAction::Move)
    }

    /// A drag as [`Dragging::started`] makes it, its source taking
    /// `actions` from version 3.
    fn started_with(version: u32, actions: DndAction) -> Self {
        Self::between(version, version, actions)
    }

    /// A drag as [`Dragging::started`] makes it, the world's data device
    /// manager bound at `ours`, the target's at `theirs`.
    fn between(ours: u32, theirs: u32, actions: DndAction) -> Self {
        let mut world = World::new();
        let version = ours;
        let ours = world.devices_at(version);
        let mut target = world.seated_neighbour();
        let target_devices = world.neighbour_devices_at(&mut target, theirs);
        let source = ours.manager.create_data_source(&world.queue(), ());
        source.offer("text/uri-list".to_owned());
        if version >= 3 {
            source.set_actions(actions);
        }
        let origin = world.surface();
        let icon = world.surface();
        let press = world.input();
        ours.device
            .start_drag(Some(&source), &origin, Some(&icon), press);
        world.pump();
        let _ = world.neighbour_heard(&mut target.neighbour);
        let _ = world.heard();
        Self {
            world,
            ours,
            source,
            origin,
            press,
            target,
            target_devices,
        }
    }

    /// The drag moved over the target's surface, at `x`, `y` of it: what
    /// the target heard.
    fn over_target(&mut self, x: f64, y: f64) -> Vec<Event> {
        let surface = self.target.surface_on_server.clone();
        self.world.server.seat.drag_to(Some((&surface, x, y)), TIME);
        self.world.neighbour_heard(&mut self.target.neighbour)
    }

    /// The target's offer, from what it heard on entering.
    fn entered_offer(&self, heard: &[Event]) -> WlDataOffer {
        device_events(heard, &self.target_devices.device)
            .into_iter()
            .find_map(|event| match event {
                wl_data_device::Event::Enter { id, .. } => id.clone(),
                _ => None,
            })
            .expect("an offer on entering")
    }

    /// What the target heard since last asked, and what the world's
    /// client heard of its source.
    fn heard(&mut self) -> (Vec<Event>, Vec<wl_data_source::Event>) {
        let target = self.world.neighbour_heard(&mut self.target.neighbour);
        let source = source_events(self.world.heard(), &self.source.id());
        (target, source)
    }
}

/// The events of `device` among `events`, by their kind alone.
fn kinds(events: &[Event], device: &WlDataDevice) -> Vec<&'static str> {
    device_events(events, device)
        .into_iter()
        .map(|event| match event {
            wl_data_device::Event::DataOffer { .. } => "data_offer",
            wl_data_device::Event::Enter { .. } => "enter",
            wl_data_device::Event::Leave => "leave",
            wl_data_device::Event::Motion { .. } => "motion",
            wl_data_device::Event::Drop => "drop",
            wl_data_device::Event::Selection { .. } => "selection",
            _ => "other",
        })
        .collect()
}

/// The events of the offer `offer` among `events`.
fn offer_events<'a>(events: &'a [Event], offer: &WlDataOffer) -> Vec<&'a wl_data_offer::Event> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::DataOffer(id, event) if *id == offer.id() => Some(event),
            _ => None,
        })
        .collect()
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The whole of a drag, press to finish: the target is offered the
/// source's types and actions on entering, told each motion, accepts a
/// type and sets its actions -- the action chosen told both sides -- is
/// told the drop, reads the data through its own descriptor, and finishes;
/// the source hears `target`, `action`, `dnd_drop_performed`, `send` and
/// `dnd_finished` in that order. A third client hears nothing of it.
#[test]
fn a_drag_from_press_to_finish_reaches_the_target_alone_and_its_data_arrives() {
    let mut drag = Dragging::started(3);
    let mut bystander = drag.world.seated_neighbour();
    let _bystander_devices = drag.world.neighbour_devices(&mut bystander);
    assert_eq!(drag.world.server.drags_started, 1);
    assert!(drag.world.server.seat.is_dragging());
    let icon = drag.world.server.seat.drag_icon().expect("the drag's icon");
    assert_eq!(
        atomos_wayland::compositor::role(&icon),
        Some(atomos_wayland::compositor::Role::DragIcon)
    );
    let (client, origin, press) = drag
        .world
        .server
        .drag_grants
        .borrow()
        .last()
        .cloned()
        .expect("the drag asked for");
    assert_eq!(client, drag.world.client.id());
    assert_eq!(origin, drag.world.on_server::<ServerSurface>(&drag.origin));
    assert_eq!(press, serial(drag.press));
    let heard = drag.over_target(5.0, 6.0);
    assert_eq!(
        kinds(&heard, &drag.target_devices.device),
        ["data_offer", "enter"]
    );
    let offer = drag.entered_offer(&heard);
    assert_eq!(offered_types(&heard, &offer.id()), ["text/uri-list"]);
    assert!(offer_events(&heard, &offer).iter().any(|event| matches!(
        event,
        wl_data_offer::Event::SourceActions { source_actions: WEnum::Value(actions) }
            if *actions == DndAction::Copy | DndAction::Move
    )));
    let heard = drag.over_target(7.0, 8.0);
    assert!(matches!(
        &device_events(&heard, &drag.target_devices.device)[..],
        [wl_data_device::Event::Motion { time: TIME, x, y }] if (*x, *y) == (7.0, 8.0)
    ));
    // Over the same point again -- a repick for a redraw -- it moved not.
    let heard = drag.over_target(7.0, 8.0);
    assert_eq!(
        kinds(&heard, &drag.target_devices.device),
        Vec::<&str>::new()
    );
    offer.accept(1, Some("text/uri-list".to_owned()));
    offer.set_actions(DndAction::Copy | DndAction::Move, DndAction::Move);
    let (heard, source) = drag.heard();
    assert!(matches!(
        &offer_events(&heard, &offer)[..],
        [wl_data_offer::Event::Action {
            dnd_action: WEnum::Value(DndAction::Move)
        }]
    ));
    assert!(
        matches!(
            &source[..],
            [
                wl_data_source::Event::Target { mime_type: Some(accepted) },
                wl_data_source::Event::Action { dnd_action: WEnum::Value(DndAction::Move) },
            ] if accepted == "text/uri-list"
        ),
        "{source:?}"
    );
    assert_eq!(drag.world.server.seat.drop_drag(), Some(Dropped::Dropped));
    assert!(!drag.world.server.seat.is_dragging());
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["drop"]);
    assert!(matches!(
        &source[..],
        [wl_data_source::Event::DndDropPerformed]
    ));
    let (reader, writer) = pipe();
    offer.receive("text/uri-list".to_owned(), writer.as_fd());
    drop(writer);
    let (_, mut source) = drag.heard();
    assert_eq!(source.len(), 1, "{source:?}");
    let Some(wl_data_source::Event::Send { mime_type, fd }) = source.pop() else {
        panic!("the source asked to send");
    };
    assert_eq!(mime_type, "text/uri-list");
    write_and_close(fd, b"file:///home/person/notes.txt\r\n");
    assert_eq!(read_all(reader), b"file:///home/person/notes.txt\r\n");
    offer.finish();
    let (_, source) = drag.heard();
    assert!(matches!(&source[..], [wl_data_source::Event::DndFinished]));
    assert_eq!(
        transfer_events(&drag.world.neighbour_heard(&mut bystander.neighbour)),
        0
    );
    drag.world
        .assert_neighbour_served(&mut drag.target.neighbour);
    drag.world.assert_served();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// A breaker of the claim that a drag is seen by the surface under the
/// pointer alone: moved from the target to a bystander's surface, the
/// target is told it left -- its offer inert, a `receive` on it asking
/// nothing -- and only then the bystander told it entered; moved over
/// nothing, the bystander is told it left. Were drag events broadcast, the
/// bystander would hear of the drag before it is under it.
#[test]
fn a_drag_moved_on_tells_the_surface_it_left_and_only_then_the_one_it_entered() {
    let mut drag = Dragging::started(3);
    let mut bystander = drag.world.seated_neighbour();
    let bystander_devices = drag.world.neighbour_devices(&mut bystander);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    offer.accept(1, Some("text/uri-list".to_owned()));
    let _ = drag.heard();
    assert_eq!(
        transfer_events(&drag.world.neighbour_heard(&mut bystander.neighbour)),
        0
    );
    let other = bystander.surface_on_server.clone();
    drag.world
        .server
        .seat
        .drag_to(Some((&other, 2.0, 2.0)), TIME);
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["leave"]);
    assert!(matches!(
        &source[..],
        [wl_data_source::Event::Target { mime_type: None }]
    ));
    let theirs = drag.world.neighbour_heard(&mut bystander.neighbour);
    assert_eq!(
        kinds(&theirs, &bystander_devices.device),
        ["data_offer", "enter"]
    );
    // The left target's offer asks nothing of the source.
    let (reader, writer) = pipe();
    offer.receive("text/uri-list".to_owned(), writer.as_fd());
    drop(writer);
    let (_, source) = drag.heard();
    assert!(source.is_empty());
    assert_eq!(read_all(reader), b"");
    drag.world.server.seat.drag_to(None, TIME);
    let theirs = drag.world.neighbour_heard(&mut bystander.neighbour);
    assert_eq!(kinds(&theirs, &bystander_devices.device), ["leave"]);
    // Let go over nothing: cancelled.
    assert_eq!(drag.world.server.seat.drop_drag(), Some(Dropped::Nowhere));
    let (_, source) = drag.heard();
    assert!(matches!(&source[..], [wl_data_source::Event::Cancelled]));
}

/// Verifies: R22.37. Technique: decision-table. Oracle: specification.
///
/// `wl_data_source.cancelled`: a drop on a target that accepted no type,
/// or chose no action -- set none, or none the source takes -- is
/// cancelled: the target told it left, never dropped.
#[test]
fn a_drop_on_a_target_that_took_no_type_or_no_action_is_cancelled() {
    for (accepted, actions) in [
        (None, Some(DndAction::Copy)),
        (Some("text/uri-list"), None),
        (Some("text/uri-list"), Some(DndAction::empty())),
        (Some("text/uri-list"), Some(DndAction::Ask)),
    ] {
        let mut drag = Dragging::started(3);
        let heard = drag.over_target(1.0, 1.0);
        let offer = drag.entered_offer(&heard);
        offer.accept(1, accepted.map(str::to_owned));
        if let Some(actions) = actions {
            offer.set_actions(actions, actions);
        }
        let _ = drag.heard();
        assert_eq!(drag.world.server.seat.drop_drag(), Some(Dropped::Refused));
        let (heard, source) = drag.heard();
        assert_eq!(
            kinds(&heard, &drag.target_devices.device),
            ["leave"],
            "{accepted:?} {actions:?}"
        );
        assert!(
            source
                .iter()
                .any(|event| matches!(event, wl_data_source::Event::Cancelled)),
            "{source:?}"
        );
    }
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// "If source is destroyed, the drag-and-drop session will be cancelled":
/// the target is told it left, the compositor that the drag ended, and the
/// pointer is free again. A drag the compositor cancels -- the session
/// locked -- ends the same way, the source told.
#[test]
fn a_drag_ends_cleanly_when_its_source_goes_or_the_compositor_cancels_it() {
    let mut drag = Dragging::started(3);
    let _ = drag.over_target(1.0, 1.0);
    drag.source.destroy();
    drag.world.pump();
    let heard = drag.world.neighbour_heard(&mut drag.target.neighbour);
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["leave"]);
    assert_eq!(drag.world.server.drags_ended, 1);
    assert!(!drag.world.server.seat.is_dragging());
    assert!(drag.world.server.seat.drag_icon().is_none());
    let mut drag = Dragging::started(3);
    let _ = drag.over_target(1.0, 1.0);
    drag.world.server.seat.cancel_drag();
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["leave"]);
    assert!(matches!(&source[..], [wl_data_source::Event::Cancelled]));
    // Nothing goes on: each step is a no-op.
    drag.world.server.seat.cancel_drag();
    assert_eq!(drag.world.server.seat.drop_drag(), None);
    drag.world.server.seat.drag_to(None, TIME);
    assert_eq!(drag.heard().1.len(), 0);
    assert_eq!(
        drag.world.server.drags_ended, 0,
        "the compositor cancelled it"
    );
}

/// Verifies: R22.37. Technique: decision-table. Oracle: specification.
///
/// `start_drag`: "the client must have an active implicit grab that
/// matches the serial" -- a breaker of the claim that a drag needs the
/// client's own press: refused by the compositor, no drag begins, nothing
/// is told the target, and the source is told it was cancelled; a second
/// drag while one goes on is refused too.
#[test]
fn a_drag_the_compositor_does_not_grant_or_a_second_one_begins_nothing() {
    let mut world = World::new();
    let ours = world.devices();
    world.server.grants = Grants::Nothing;
    let source = ours.manager.create_data_source(&world.queue(), ());
    source.set_actions(DndAction::Copy);
    let origin = world.surface();
    let icon = world.surface();
    ours.device
        .start_drag(Some(&source), &origin, Some(&icon), world.input());
    let heard = world.heard();
    assert!(matches!(
        &source_events(heard, &source.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
    assert_eq!(world.server.drags_started, 0);
    assert_eq!(world.server.drags_refused, 1, "the compositor told");
    assert!(!world.server.seat.is_dragging());
    // The icon of a drag refused keeps no role, as Weston leaves it.
    let on_server: ServerSurface = world.on_server(&icon);
    assert_eq!(atomos_wayland::compositor::role(&on_server), None);
    let mut drag = Dragging::started(3);
    let second = drag
        .ours
        .manager
        .create_data_source(&drag.world.queue(), ());
    second.set_actions(DndAction::Copy);
    let press = drag.world.input();
    drag.ours
        .device
        .start_drag(Some(&second), &drag.origin, None, press);
    let heard = drag.world.heard();
    assert!(matches!(
        &source_events(heard, &second.id())[..],
        [wl_data_source::Event::Cancelled]
    ));
    assert_eq!(drag.world.server.drags_started, 1);
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A drag without a source -- within one client -- is told to that client's
/// surfaces alone, with no offer; another client's surface hears nothing,
/// and the drop reaches the origin's client.
#[test]
fn a_drag_without_a_source_reaches_its_own_client_alone() {
    let mut world = World::new();
    let ours = world.devices();
    let mut other = world.seated_neighbour();
    let other_devices = world.neighbour_devices(&mut other);
    let origin = world.surface();
    ours.device.start_drag(None, &origin, None, world.input());
    world.pump();
    let theirs = other.surface_on_server.clone();
    world.server.seat.drag_to(Some((&theirs, 1.0, 1.0)), TIME);
    assert_eq!(
        transfer_events(&world.neighbour_heard(&mut other.neighbour)),
        0
    );
    let on_server: ServerSurface = world.on_server(&origin);
    world
        .server
        .seat
        .drag_to(Some((&on_server, 3.0, 4.0)), TIME);
    let heard = world.heard();
    assert!(matches!(
        &device_events(&heard, &ours.device)[..],
        [wl_data_device::Event::Enter { id: None, .. }]
    ));
    // Off its own surface and back: told it left, with no source to tell.
    world.server.seat.drag_to(None, TIME);
    assert_eq!(kinds(&world.heard(), &ours.device), ["leave"]);
    world
        .server
        .seat
        .drag_to(Some((&on_server, 3.0, 4.0)), TIME);
    assert_eq!(kinds(&world.heard(), &ours.device), ["enter"]);
    assert_eq!(world.server.seat.drop_drag(), Some(Dropped::Dropped));
    assert_eq!(kinds(&world.heard(), &ours.device), ["drop"]);
    let _ = other_devices;
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// Decision 0303's lock screen (item 4) is offered no drag: a surface of
/// the lock's role under the pointer hears nothing of it.
#[test]
fn the_lock_screen_is_offered_no_drag() {
    let mut world = World::served_as(Access::Shell(ShellRole::Lock));
    let ours = world.devices();
    let mut dragger = world.seated_neighbour();
    let dragger_devices = world.neighbour_devices(&mut dragger);
    let source = dragger_devices
        .manager
        .create_data_source(&dragger.neighbour.queue(), ());
    source.offer("text/plain".to_owned());
    dragger_devices
        .device
        .start_drag(Some(&source), &dragger.surface, None, world.input());
    let _ = world.neighbour_heard(&mut dragger.neighbour);
    assert!(world.server.seat.is_dragging(), "the drag began");
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    world
        .server
        .seat
        .drag_to(Some((&on_server, 1.0, 1.0)), TIME);
    assert_eq!(transfer_events(&world.heard()), 0);
    let _ = ours;
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// The accesses in a drag: a sandboxed client's drag reaches its target
/// and drops as a public client's does, and a sandboxed client under the
/// pointer is offered another's drag as any; the lock screen, the
/// control, is offered none (decision 0303, item 4). Nothing depends on
/// what program a client is.
#[test]
fn a_sandboxed_client_drags_and_is_dragged_to_as_any_and_the_lock_screen_is_offered_none() {
    for (access, takes_part) in partitions() {
        // The origin: the world's client, of `access`, where it takes part.
        if takes_part {
            let mut world = World::<atomos_wayland_harness::Harness>::served_as(access.clone());
            let ours = world.devices();
            let mut target = world.seated_neighbour();
            let target_devices = world.neighbour_devices(&mut target);
            let source = ours.manager.create_data_source(&world.queue(), ());
            source.offer("text/uri-list".to_owned());
            source.set_actions(DndAction::Copy);
            let origin = world.surface();
            ours.device
                .start_drag(Some(&source), &origin, None, world.input());
            world.pump();
            let theirs = target.surface_on_server.clone();
            world.server.seat.drag_to(Some((&theirs, 1.0, 1.0)), TIME);
            let heard = world.neighbour_heard(&mut target.neighbour);
            let offer = device_events(&heard, &target_devices.device)
                .into_iter()
                .find_map(|event| match event {
                    wl_data_device::Event::Enter { id, .. } => id.clone(),
                    _ => None,
                })
                .expect("the target offered the drag, whoever dragged");
            offer.accept(1, Some("text/uri-list".to_owned()));
            offer.set_actions(DndAction::Copy, DndAction::Copy);
            let _ = world.neighbour_heard(&mut target.neighbour);
            assert_eq!(
                world.server.seat.drop_drag(),
                Some(Dropped::Dropped),
                "from {access:?}"
            );
        }
        // The target: the world's client under another's drag.
        let mut world = World::<atomos_wayland_harness::Harness>::served_as(access.clone());
        let _ours = world.devices();
        let mut dragger = world.seated_neighbour();
        let dragger_devices = world.neighbour_devices(&mut dragger);
        let source = dragger_devices
            .manager
            .create_data_source(&dragger.neighbour.queue(), ());
        source.offer("text/plain".to_owned());
        dragger_devices
            .device
            .start_drag(Some(&source), &dragger.surface, None, world.input());
        let _ = world.neighbour_heard(&mut dragger.neighbour);
        let surface = world.surface();
        let on_server: ServerSurface = world.on_server(&surface);
        world
            .server
            .seat
            .drag_to(Some((&on_server, 1.0, 1.0)), TIME);
        assert_eq!(
            transfer_events(&world.heard()) > 0,
            takes_part,
            "to {access:?}"
        );
    }
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::RETAINED_BYTES`: a value a client sizes counted while it is
/// kept).
///
/// The mime type a target accepts is kept counted as its own: its text
/// and the string that holds it, in place of the one it accepted before,
/// and given back as it accepts none.
#[test]
fn a_target_s_accepted_type_is_counted_as_its_own_while_it_is_kept() {
    let mut drag = Dragging::started(3);
    let heard = drag.over_target(5.0, 6.0);
    let offer = drag.entered_offer(&heard);
    let target = drag.target.neighbour.client.id();
    let before = drag.world.server.retained.held(&target);
    let string = size_of::<atomos_wayland_protocols::WireString>();
    offer.accept(1, Some("text/uri-list".to_owned()));
    let _ = drag.heard();
    assert_eq!(
        drag.world.server.retained.held(&target),
        before + string + "text/uri-list".len()
    );
    offer.accept(1, Some("text/plain".to_owned()));
    let _ = drag.heard();
    assert_eq!(
        drag.world.server.retained.held(&target),
        before + string + "text/plain".len()
    );
    offer.accept(1, None);
    let _ = drag.heard();
    assert_eq!(drag.world.server.retained.held(&target), before);
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A client older than version 3 takes part without actions: it copies,
/// its acceptance alone decides the drop, and its source, which knows no
/// `cancelled` but for being replaced, is not told one.
#[test]
fn a_client_older_than_version_three_drags_and_drops_by_its_acceptance_alone() {
    let mut drag = Dragging::started(2);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    offer.accept(1, Some("text/uri-list".to_owned()));
    let _ = drag.heard();
    drag.world.server.seat.drop_drag();
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["drop"]);
    assert!(source.is_empty(), "{source:?}");
    // The target lets the dropped offer go: a source of version 2 knows no
    // `dnd_finished`, and is told nothing.
    offer.destroy();
    let (_, source) = drag.heard();
    assert!(source.is_empty(), "{source:?}");
    drag.world.assert_served();
    let mut drag = Dragging::started(2);
    let _ = drag.over_target(1.0, 1.0);
    drag.world.server.seat.drop_drag();
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["leave"]);
    assert!(source.is_empty(), "{source:?}");
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// A dropped offer destroyed unfinished cancels its source (Weston's
/// `data_offer_destroy`); after the drop, a target's change of action is
/// told the source alone.
#[test]
fn a_dropped_offer_destroyed_unfinished_cancels_its_source() {
    let mut drag = Dragging::started(3);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    offer.accept(1, Some("text/uri-list".to_owned()));
    offer.set_actions(DndAction::Copy, DndAction::Copy);
    let _ = drag.heard();
    drag.world.server.seat.drop_drag();
    let _ = drag.heard();
    offer.set_actions(DndAction::Move, DndAction::Move);
    let (heard, source) = drag.heard();
    assert!(offer_events(&heard, &offer).is_empty());
    assert!(matches!(
        &source[..],
        [wl_data_source::Event::Action {
            dnd_action: WEnum::Value(DndAction::Move)
        }]
    ));
    offer.destroy();
    let (_, source) = drag.heard();
    assert!(matches!(&source[..], [wl_data_source::Event::Cancelled]));
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// `start_drag`: "If the icon surface already has another role, it raises
/// a protocol error."
#[test]
fn an_icon_with_another_role_is_the_role_error() {
    let mut world = World::new();
    let ours = world.devices();
    let window = world.window();
    ours.device
        .start_drag(None, &window.surface, Some(&window.surface), world.input());
    assert_eq!(
        world.assert_refused("wl_data_device", ROLE),
        "the drag's icon already has another role"
    );
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A source of version 3 that set no actions takes none: its target is
/// offered no action, chooses none whatever it takes, and its drop is
/// refused -- the source cancelled -- as Mutter's
/// `meta_wayland_data_source_get_actions` and `wl_data_source.set_actions`
/// ("the source does not take part in action negotiation") have it.
#[test]
fn a_source_that_set_no_actions_offers_none_and_its_drop_is_refused() {
    let mut world = World::new();
    let ours = world.devices_at(3);
    let mut target = world.seated_neighbour();
    let target_devices = world.neighbour_devices_at(&mut target, 3);
    let source = ours.manager.create_data_source(&world.queue(), ());
    source.offer("text/uri-list".to_owned());
    let origin = world.surface();
    ours.device
        .start_drag(Some(&source), &origin, None, world.input());
    world.pump();
    let _ = world.heard();
    let theirs = target.surface_on_server.clone();
    world.server.seat.drag_to(Some((&theirs, 1.0, 1.0)), TIME);
    let heard = world.neighbour_heard(&mut target.neighbour);
    let offer = device_events(&heard, &target_devices.device)
        .into_iter()
        .find_map(|event| match event {
            wl_data_device::Event::Enter { id, .. } => id.clone(),
            _ => None,
        })
        .expect("an offer on entering");
    assert!(
        offer_events(&heard, &offer).iter().any(|event| matches!(
            event,
            wl_data_offer::Event::SourceActions { source_actions: WEnum::Value(actions) }
                if actions.is_empty()
        )),
        "{heard:?}"
    );
    offer.accept(1, Some("text/uri-list".to_owned()));
    offer.set_actions(DndAction::Copy | DndAction::Move, DndAction::Copy);
    let heard = world.neighbour_heard(&mut target.neighbour);
    assert!(
        !offer_events(&heard, &offer)
            .iter()
            .any(|event| matches!(event, wl_data_offer::Event::Action { .. })),
        "{heard:?}"
    );
    assert_eq!(world.server.seat.drop_drag(), Some(Dropped::Refused));
    let source_heard = source_events(world.heard(), &source.id());
    assert!(
        source_heard
            .iter()
            .any(|event| matches!(event, wl_data_source::Event::Cancelled)),
        "{source_heard:?}"
    );
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// An offer the drag left accepts nothing more: its `accept` is served
/// and its source is told no target.
#[test]
fn an_offer_the_drag_left_tells_its_source_no_acceptance() {
    let mut drag = Dragging::started(3);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    drag.world.server.seat.drag_to(None, TIME);
    let (heard, _) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["leave"]);
    offer.accept(1, Some("text/uri-list".to_owned()));
    let (_, source) = drag.heard();
    assert!(source.is_empty(), "{source:?}");
    drag.world
        .assert_neighbour_served(&mut drag.target.neighbour);
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A source older than version 3 copies, and is told nothing it cannot
/// hear: its target of version 3 is offered copying, its choice told the
/// target alone, the drop done by its acceptance, and the finish taken
/// without a `dnd_finished` the source has no event for.
#[test]
fn a_source_older_than_version_three_copies_and_hears_nothing_newer() {
    let mut drag = Dragging::between(2, 3, DndAction::Copy | DndAction::Move);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    assert!(
        offer_events(&heard, &offer).iter().any(|event| matches!(
            event,
            wl_data_offer::Event::SourceActions { source_actions: WEnum::Value(actions) }
                if *actions == DndAction::Copy
        )),
        "{heard:?}"
    );
    offer.accept(1, Some("text/uri-list".to_owned()));
    offer.set_actions(DndAction::Copy | DndAction::Move, DndAction::Move);
    let (heard, source) = drag.heard();
    assert!(
        offer_events(&heard, &offer).iter().any(|event| matches!(
            event,
            wl_data_offer::Event::Action { dnd_action: WEnum::Value(action) }
                if *action == DndAction::Copy
        )),
        "{heard:?}"
    );
    assert!(
        source
            .iter()
            .all(|event| matches!(event, wl_data_source::Event::Target { .. })),
        "{source:?}"
    );
    assert_eq!(drag.world.server.seat.drop_drag(), Some(Dropped::Dropped));
    let _ = drag.heard();
    offer.finish();
    let (_, source) = drag.heard();
    assert!(source.is_empty(), "{source:?}");
    drag.world
        .assert_neighbour_served(&mut drag.target.neighbour);
}

/// The target's offer of a drag dropped with `text/uri-list` accepted and
/// `chosen` taken, ready to be finished.
fn dropped_with(chosen: DndAction) -> (Dragging, WlDataOffer) {
    let mut drag = Dragging::started_with(3, DndAction::Copy | DndAction::Move | DndAction::Ask);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    offer.accept(1, Some("text/uri-list".to_owned()));
    offer.set_actions(chosen, chosen);
    let _ = drag.heard();
    drag.world.server.seat.drop_drag();
    let _ = drag.heard();
    (drag, offer)
}

/// The target's client, ended: the error it was told, its interface and
/// code, and its message.
fn target_refused(drag: &mut Dragging) -> (String, u32, String) {
    let _ = drag.world.neighbour_heard(&mut drag.target.neighbour);
    let error = drag
        .target
        .neighbour
        .protocol_error()
        .expect("the target was ended");
    (error.object_interface, error.code, error.message)
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A target older than version 3 copies, as Weston's and Mutter's
/// `data_offer_choose_action` take it: a source of version 3 that copies is
/// told so on entering, the target's acceptance alone decides the drop,
/// and the target letting the offer go -- it has no `finish` -- finishes
/// the drop for the source, as Weston's `destroy_data_offer` does.
#[test]
fn a_target_older_than_version_three_copies_and_finishes_by_letting_the_offer_go() {
    let mut drag = Dragging::between(3, 2, DndAction::Copy | DndAction::Move);
    let heard = drag.over_target(1.0, 1.0);
    let offer = drag.entered_offer(&heard);
    let (_, source) = drag.heard();
    assert!(
        matches!(
            &source[..],
            [wl_data_source::Event::Action { dnd_action: WEnum::Value(action) }]
                if *action == DndAction::Copy
        ),
        "{source:?}"
    );
    offer.accept(1, Some("text/uri-list".to_owned()));
    let _ = drag.heard();
    drag.world.server.seat.drop_drag();
    let (heard, source) = drag.heard();
    assert_eq!(kinds(&heard, &drag.target_devices.device), ["drop"]);
    assert!(
        matches!(&source[..], [wl_data_source::Event::DndDropPerformed]),
        "{source:?}"
    );
    offer.destroy();
    let (_, source) = drag.heard();
    assert!(
        matches!(&source[..], [wl_data_source::Event::DndFinished]),
        "{source:?}"
    );
}

/// Verifies: R22.37. Technique: decision-table. Oracle: specification.
///
/// Each of `wl_data_offer`'s refusals: a finish before the drop
/// (`invalid_finish`), a finish once the type accepted was taken back
/// (`invalid_finish`), a finish of a selection's offer (`invalid_finish`),
/// a finish with the "ask" action not settled (`invalid_offer`), any
/// request but destroy after the finish (`invalid_offer`), actions outside
/// the enumeration (`invalid_action_mask`), a preferred action not one of
/// those taken (`invalid_action`), and actions on a selection's offer
/// (`invalid_offer`).
#[test]
fn an_offer_refuses_what_the_protocol_refuses_each_with_its_error() {
    let finish_early = {
        let mut drag = Dragging::started(3);
        let heard = drag.over_target(1.0, 1.0);
        drag.entered_offer(&heard).finish();
        target_refused(&mut drag)
    };
    assert_eq!(
        finish_early,
        (
            "wl_data_offer".to_owned(),
            INVALID_FINISH,
            "the offer is finished before its drop".to_owned()
        )
    );
    let finish_unaccepted = {
        let (mut drag, offer) = dropped_with(DndAction::Copy);
        offer.accept(2, None);
        offer.finish();
        target_refused(&mut drag)
    };
    assert_eq!(
        (finish_unaccepted.1, finish_unaccepted.2.as_str()),
        (
            INVALID_FINISH,
            "the offer is finished with no mime type accepted"
        )
    );
    let finish_asking = {
        let (mut drag, offer) = dropped_with(DndAction::Ask);
        offer.finish();
        target_refused(&mut drag)
    };
    assert_eq!(finish_asking.1, INVALID_OFFER);
    let after_finish = {
        let (mut drag, offer) = dropped_with(DndAction::Copy);
        offer.finish();
        offer.accept(2, None);
        target_refused(&mut drag)
    };
    assert_eq!(
        (after_finish.1, after_finish.2.as_str()),
        (INVALID_OFFER, "a finished offer accepts nothing")
    );
    let receive_after_finish = {
        let (mut drag, offer) = dropped_with(DndAction::Copy);
        offer.finish();
        let (_reader, writer) = pipe();
        offer.receive("text/uri-list".to_owned(), writer.as_fd());
        target_refused(&mut drag)
    };
    assert_eq!(
        (receive_after_finish.1, receive_after_finish.2.as_str()),
        (INVALID_OFFER, "a finished offer receives nothing")
    );
    let finish_twice = {
        let (mut drag, offer) = dropped_with(DndAction::Copy);
        offer.finish();
        offer.finish();
        target_refused(&mut drag)
    };
    assert_eq!(finish_twice.1, INVALID_OFFER);
    let actions_after_finish = {
        let (mut drag, offer) = dropped_with(DndAction::Copy);
        offer.finish();
        offer.set_actions(DndAction::Copy, DndAction::Copy);
        target_refused(&mut drag)
    };
    assert_eq!(actions_after_finish.1, INVALID_OFFER);
    let unknown = {
        let mut drag = Dragging::started(3);
        let heard = drag.over_target(1.0, 1.0);
        drag.entered_offer(&heard)
            .set_actions(DndAction::from_bits_retain(8), DndAction::empty());
        target_refused(&mut drag)
    };
    assert_eq!(unknown.1, INVALID_ACTION_MASK);
    for preferred in [
        DndAction::Copy | DndAction::Move,
        DndAction::Ask,
        DndAction::from_bits_retain(16),
    ] {
        let mut drag = Dragging::started(3);
        let heard = drag.over_target(1.0, 1.0);
        drag.entered_offer(&heard)
            .set_actions(DndAction::Copy | DndAction::Move, preferred);
        assert_eq!(target_refused(&mut drag).1, INVALID_ACTION, "{preferred:?}");
    }
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A selection's offer is no drag's: it takes no actions and is never
/// finished, and its `accept` changes nothing.
#[test]
fn a_selection_s_offer_takes_no_actions_and_no_finish() {
    for finish in [false, true] {
        let mut world = World::new();
        let ours = world.devices();
        let surface = world.surface();
        let on_server: ServerSurface = world.on_server(&surface);
        world.server.seat.set_keyboard_focus(Some(&on_server));
        let source = ours.manager.create_data_source(&world.queue(), ());
        source.offer("text/plain".to_owned());
        ours.device.set_selection(Some(&source), world.input());
        let heard = world.heard();
        let offer = common::transfer::selection_of(&heard, &ours.device)
            .and_then(Selected::offer)
            .expect("offered");
        offer.accept(1, Some("text/plain".to_owned()));
        world.assert_served();
        if finish {
            offer.finish();
            assert_eq!(
                world.assert_refused("wl_data_offer", INVALID_FINISH),
                "a selection's offer is not finished"
            );
        } else {
            offer.set_actions(DndAction::Copy, DndAction::Copy);
            assert_eq!(
                world.assert_refused("wl_data_offer", INVALID_OFFER),
                "a selection's offer takes no actions"
            );
        }
    }
}
