// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! tablet-v2 (`zwp_tablet_manager_v2`, version 2): drawing tablets, their
//! tools -- a stylus, its eraser, an airbrush, a lens -- and their pads,
//! with the pads' buttons, rings, strips and dials, as Mutter's
//! `meta-wayland-tablet*.c` serve them.
//!
//! A client asks the global for the tablet seat of its `wl_seat`, and is
//! handed an object for every tablet, every tool and every pad the
//! compositor knows -- each described, then `done` --, and for each one
//! the compositor adds later; one taken away is `removed`. The compositor
//! says what the devices did ([`TabletState`]'s methods); what this module
//! keeps is which client was told what:
//!
//! - **A tool's focus** is the surface the compositor names under it
//!   ([`TabletState::tool_focus`]): its client is told `proximity_in` with
//!   the tablet and the surface, every axis, `down` and `up` and every
//!   button while the focus is there, each batch ended by a `frame`, and
//!   `proximity_out` as the focus leaves or the tool leaves the tablet. A
//!   client with no object of the tool is told nothing: what it hears
//!   instead -- the pointer -- is the compositor's decision
//!   ([`TabletState::takes_tool`]).
//! - **A tool's cursor** is the client's to set while it has the tool's
//!   focus, for its latest `proximity_in` alone, as `wl_pointer`'s cursor
//!   is ([`TabletHandler::tool_cursor`]); a surface of another role is the
//!   protocol's `role` error.
//! - **A pad's focus** is the surface the compositor names, the keyboard's
//!   focus's as Mutter has it ([`TabletState::pad_focus`]): `enter` and
//!   `leave` with the tablet, and its buttons, rings, strips, dials and
//!   modes told to the client there alone.
//! - **Feedback** a client gives a pad's button, ring, strip or dial --
//!   what it does there, which GNOME's on-screen display shows -- is not
//!   shown: atomos has no such display yet (the Wacom page is decision
//!   0340's "none"), and the request is read and dropped.
//! - **Every bound of [`crate::quota`] holds**: a client makes at most
//!   [`quota::TABLET_SEATS`] tablet seats; what each is handed is bounded
//!   by the devices plugged.

use std::sync::{Arc, Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::tablet::server::zwp_tablet_manager_v2::{self, ZwpTabletManagerV2};
use atomos_wayland_protocols::tablet::server::zwp_tablet_pad_dial_v2::ZwpTabletPadDialV2;
use atomos_wayland_protocols::tablet::server::zwp_tablet_pad_group_v2::{
    self, ZwpTabletPadGroupV2,
};
use atomos_wayland_protocols::tablet::server::zwp_tablet_pad_ring_v2::{self, ZwpTabletPadRingV2};
use atomos_wayland_protocols::tablet::server::zwp_tablet_pad_strip_v2::{
    self, ZwpTabletPadStripV2,
};
use atomos_wayland_protocols::tablet::server::zwp_tablet_pad_v2::{self, ZwpTabletPadV2};
use atomos_wayland_protocols::tablet::server::zwp_tablet_seat_v2::ZwpTabletSeatV2;
use atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::{self, ZwpTabletToolV2};
use atomos_wayland_protocols::tablet::server::zwp_tablet_v2::{self, ZwpTabletV2};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, ObjectId,
    Resource, Taken, Ticket,
};

use crate::compositor::{Role, give_role};
use crate::geometry::Point;
use crate::locking::locked;
use crate::quota::{self, Count, Ending, refuse};
use crate::seat::CursorImage;
use crate::serial::{Serial, SerialCounter};

/// The version of `zwp_tablet_manager_v2` served: 2, which adds a pad's
/// dials and a tablet's bus, as Mutter serves since 48.
pub const TABLET_VERSION: u32 = 2;

/// What the compositor is told by the tablets' clients.
pub trait TabletHandler {
    /// The client with a tool's focus asked for `image` as the tool's
    /// cursor, for its latest entry.
    fn tool_cursor(&mut self, tool: ToolId, image: CursorImage);
}

/// A tablet, as the compositor names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TabletId(u32);

/// A tool, as the compositor names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ToolId(u32);

/// A pad, as the compositor names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PadId(u32);

/// A tablet as clients are told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabletInfo {
    /// Its name, as the kernel gives it.
    pub name: WireString,
    /// Its USB vendor's number, nought where it has none.
    pub vendor: u32,
    /// Its USB product's number, nought where it has none.
    pub product: u32,
    /// Its device node's path, `/dev/input/event7`.
    pub path: WireString,
    /// The bus it is on, where it is one the protocol names.
    pub bus: Option<zwp_tablet_v2::Bustype>,
}

/// A tool as clients are told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInfo {
    /// Its kind.
    pub kind: zwp_tablet_tool_v2::Type,
    /// Its serial number, nought where it has none.
    pub serial: u64,
    /// Wacom's number of its kind, nought where it has none.
    pub wacom_id: u64,
    /// The axes it has beyond a position.
    pub capabilities: Vec<zwp_tablet_tool_v2::Capability>,
}

/// A group of a pad's controls, which share its modes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupInfo {
    /// The buttons of the group, by their numbers on the pad.
    pub buttons: Vec<u32>,
    /// How many rings it has.
    pub rings: u32,
    /// How many strips it has.
    pub strips: u32,
    /// How many dials it has.
    pub dials: u32,
    /// How many modes it switches between; nought where none.
    pub modes: u32,
    /// The mode it is in, from nought: told after each `enter` of the pad,
    /// as tablet-v2 asks, and kept as it switches ([`TabletState::pad_mode`]).
    pub mode: u32,
}

/// A pad as clients are told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PadInfo {
    /// The tablet it is of.
    pub tablet: TabletId,
    /// Its device node's path.
    pub path: WireString,
    /// How many buttons it has.
    pub buttons: u32,
    /// Its groups, each control in one.
    pub groups: Vec<GroupInfo>,
}

/// A tool's axes, as one frame of the tablet changed them: each a value
/// where it changed.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Axes {
    /// Where on the focused surface, in its logical pixels.
    pub position: Option<(f64, f64)>,
    /// How hard the tip presses, from 0 to 65535.
    pub pressure: Option<u32>,
    /// How far the tool is above the tablet, from 0 to 65535.
    pub distance: Option<u32>,
    /// Its tilt, in degrees from upright: right and towards the person.
    pub tilt: Option<(f64, f64)>,
    /// Its turn about its own axis, in degrees clockwise.
    pub rotation: Option<f64>,
    /// An airbrush's finger wheel, from -65535 to 65535.
    pub slider: Option<i32>,
    /// A lens's wheel: its turn in degrees, and its clicks.
    pub wheel: Option<(f64, i32)>,
}

/// A pad's control moved.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Control {
    /// A ring: its position in degrees clockwise from the top, or none
    /// where the finger lifted.
    Ring {
        /// Which ring of the pad, counted over its groups.
        index: usize,
        /// Where, or none at its stop.
        angle: Option<f64>,
    },
    /// A strip: its position from 0 to 65535, or none where the finger
    /// lifted.
    Strip {
        /// Which strip of the pad, counted over its groups.
        index: usize,
        /// Where, or none at its stop.
        position: Option<u32>,
    },
    /// A dial: its turn in 120ths of a detent.
    Dial {
        /// Which dial of the pad, counted over its groups.
        index: usize,
        /// How far.
        value120: i32,
    },
}

/// One client's tablet seat: what it was handed.
#[derive(Debug)]
struct TabletSeat {
    object: ZwpTabletSeatV2,
    tablets: Vec<(TabletId, ZwpTabletV2)>,
    tools: Vec<(ToolId, ZwpTabletToolV2)>,
    pads: Vec<(PadId, PadObjects)>,
    /// The seat's place in its client's count of tablet seats, given back
    /// as the seat is forgotten; held for its drop alone.
    _ticket: Ticket,
}

impl TabletSeat {
    /// The object of `tablet` this seat was handed, where it is alive.
    fn tablet(&self, tablet: TabletId) -> Option<ZwpTabletV2> {
        self.tablets
            .iter()
            .find(|(id, object)| *id == tablet && object.is_alive())
            .map(|(_, object)| object.clone())
    }
}

/// A pad's objects as one tablet seat was handed them.
#[derive(Debug)]
struct PadObjects {
    pad: ZwpTabletPadV2,
    groups: Vec<GroupObjects>,
}

/// A group's objects, and its rings, strips and dials in the pad's order.
#[derive(Debug)]
struct GroupObjects {
    group: ZwpTabletPadGroupV2,
    rings: Vec<ZwpTabletPadRingV2>,
    strips: Vec<ZwpTabletPadStripV2>,
    dials: Vec<ZwpTabletPadDialV2>,
}

/// Where a tool's focus is, and what its client was told.
#[derive(Debug, Clone, Default)]
struct ToolFocus {
    surface: Option<WlSurface>,
    /// The tablet it is over there: what a tablet seat made later is told
    /// it came in over.
    tablet: Option<TabletId>,
    /// The client of the surface, kept: told the tool left, its tip up and
    /// its buttons let go though the surface is gone.
    client: Option<ClientId>,
    /// The serial of the entry its client was told: what a cursor is set
    /// for.
    entered: Option<Serial>,
    /// Whether its tip is down, as its client was told.
    down: bool,
}

/// What the tablets' state holds.
#[derive(Debug)]
struct Inner {
    next: u32,
    tablets: Vec<(TabletId, TabletInfo)>,
    tools: Vec<(ToolId, ToolInfo, ToolFocus)>,
    pads: Vec<(PadId, PadInfo, Option<WlSurface>)>,
    seats: Vec<TabletSeat>,
    /// The tablet seats of each client, under [`quota::TABLET_SEATS`].
    seat_count: Count,
}

impl Inner {
    /// No tablet known yet, no seat made.
    fn new() -> Self {
        Self {
            next: 0,
            tablets: Vec::new(),
            tools: Vec::new(),
            pads: Vec::new(),
            seats: Vec::new(),
            seat_count: Count::new(quota::TABLET_SEATS, "tablet seats of one client"),
        }
    }

    /// A number not given before.
    const fn next(&mut self) -> u32 {
        self.next = self.next.wrapping_add(1);
        self.next
    }

    /// The tablet seats of `client`.
    fn seats_of<'a>(&'a self, client: &'a ClientId) -> impl Iterator<Item = &'a TabletSeat> + 'a {
        self.seats
            .iter()
            .filter(move |seat| seat.object.client().is_some_and(|its| its.id() == *client))
    }

    /// Every object of `tool` of `client`.
    fn tool_objects(&self, tool: ToolId, client: &ClientId) -> Vec<ZwpTabletToolV2> {
        self.seats_of(client)
            .flat_map(|seat| &seat.tools)
            .filter(|(id, object)| *id == tool && object.is_alive())
            .map(|(_, object)| object.clone())
            .collect()
    }

    /// Every object of `tool` of `client`, each with the object of
    /// `tablet` its tablet seat was handed, where it was.
    fn tool_with_tablet(
        &self,
        tool: ToolId,
        tablet: TabletId,
        client: &ClientId,
    ) -> Vec<(ZwpTabletToolV2, Option<ZwpTabletV2>)> {
        self.seats_of(client)
            .flat_map(|seat| {
                let named = seat.tablet(tablet);
                seat.tools
                    .iter()
                    .filter(|(id, object)| *id == tool && object.is_alive())
                    .map(move |(_, object)| (object.clone(), named.clone()))
            })
            .collect()
    }

    /// The tablet whose pad `pad` is.
    fn tablet_of(&self, pad: PadId) -> Option<TabletId> {
        self.pads
            .iter()
            .find(|(id, ..)| *id == pad)
            .map(|(_, info, _)| info.tablet)
    }
}

/// The tablets, their tools and pads, and the global clients ask for them.
#[derive(Debug)]
pub struct TabletState {
    inner: Arc<Mutex<Inner>>,
    serials: Arc<SerialCounter>,
}

/// What the global and each manager carry: the state.
#[derive(Debug)]
pub struct TabletManagerData {
    inner: Arc<Mutex<Inner>>,
    /// The compositor's one counter: a new tablet seat's entries are told
    /// with its serials.
    serials: Arc<SerialCounter>,
}

/// What every object the manager hands out carries: the state, held
/// weakly.
#[derive(Debug)]
pub struct TabletObjectData {
    inner: Weak<Mutex<Inner>>,
}

/// What a tool's object carries: the state, held weakly, and the tool.
#[derive(Debug)]
pub struct ToolData {
    inner: Weak<Mutex<Inner>>,
    tool: ToolId,
}

impl Drop for TabletState {
    /// The objects let go, so that no cycle through them outlives the
    /// display.
    fn drop(&mut self) {
        locked(&self.inner).seats.clear();
    }
}

impl TabletState {
    /// The global made on `display`, no tablet known yet; serials come
    /// from `serials`, the compositor's one counter.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, serials: Arc<SerialCounter>) -> Self
    where
        D: GlobalDispatch<ZwpTabletManagerV2, TabletManagerData> + 'static,
    {
        let inner = Arc::new(Mutex::new(Inner::new()));
        let _global = display.create_global::<D, ZwpTabletManagerV2, TabletManagerData>(
            TABLET_VERSION,
            TabletManagerData {
                inner: Arc::clone(&inner),
                serials: Arc::clone(&serials),
            },
        );
        Self { inner, serials }
    }

    /// A tablet plugged: every tablet seat handed it.
    #[must_use = "the number is what its events are told by"]
    pub fn add_tablet<D>(&self, info: TabletInfo) -> TabletId
    where
        D: Dispatch<ZwpTabletV2, TabletObjectData> + 'static,
    {
        let mut inner = locked(&self.inner);
        let id = TabletId(inner.next());
        let weak = Arc::downgrade(&self.inner);
        for seat in &mut inner.seats {
            seat.tablets
                .extend(hand_tablet::<D>(&seat.object, &info, &weak).map(|object| (id, object)));
        }
        inner.tablets.push((id, info));
        id
    }

    /// A tablet unplugged: every tablet seat told it was removed, its pads
    /// with it.
    pub fn remove_tablet(&self, tablet: TabletId) {
        let pads: Vec<PadId> = {
            let inner = locked(&self.inner);
            inner
                .pads
                .iter()
                .filter(|(_, info, _)| info.tablet == tablet)
                .map(|(id, ..)| *id)
                .collect()
        };
        for pad in pads {
            self.remove_pad(pad);
        }
        let mut inner = locked(&self.inner);
        inner.tablets.retain(|(id, _)| *id != tablet);
        for seat in &mut inner.seats {
            seat.tablets.retain(|(id, object)| {
                if *id == tablet {
                    object.removed();
                }
                *id != tablet
            });
        }
    }

    /// A tool first seen: every tablet seat handed it.
    #[must_use = "the number is what its events are told by"]
    pub fn add_tool<D>(&self, info: ToolInfo) -> ToolId
    where
        D: Dispatch<ZwpTabletToolV2, ToolData> + 'static,
    {
        let mut inner = locked(&self.inner);
        let id = ToolId(inner.next());
        let weak = Arc::downgrade(&self.inner);
        for seat in &mut inner.seats {
            seat.tools
                .extend(hand_tool::<D>(&seat.object, id, &info, &weak).map(|object| (id, object)));
        }
        inner.tools.push((id, info, ToolFocus::default()));
        id
    }

    /// A tool gone with its tablet: its focus left, every tablet seat told
    /// it was removed.
    pub fn remove_tool(&self, tool: ToolId) {
        self.tool_focus(tool, None, 0);
        let mut inner = locked(&self.inner);
        inner.tools.retain(|(id, ..)| *id != tool);
        for seat in &mut inner.seats {
            seat.tools.retain(|(id, object)| {
                if *id == tool {
                    object.removed();
                }
                *id != tool
            });
        }
    }

    /// A pad plugged: every tablet seat handed it with its groups.
    #[must_use = "the number is what its events are told by"]
    pub fn add_pad<D>(&self, info: PadInfo) -> PadId
    where
        D: Dispatch<ZwpTabletPadV2, TabletObjectData>
            + Dispatch<ZwpTabletPadGroupV2, TabletObjectData>
            + Dispatch<ZwpTabletPadRingV2, TabletObjectData>
            + Dispatch<ZwpTabletPadStripV2, TabletObjectData>
            + Dispatch<ZwpTabletPadDialV2, TabletObjectData>
            + 'static,
    {
        let mut inner = locked(&self.inner);
        let id = PadId(inner.next());
        let weak = Arc::downgrade(&self.inner);
        for seat in &mut inner.seats {
            seat.pads
                .extend(hand_pad::<D>(&seat.object, &info, &weak).map(|objects| (id, objects)));
        }
        inner.pads.push((id, info, None));
        id
    }

    /// A pad unplugged: its focus left, every tablet seat told it was
    /// removed.
    pub fn remove_pad(&self, pad: PadId) {
        self.pad_focus(pad, None);
        let mut inner = locked(&self.inner);
        inner.pads.retain(|(id, ..)| *id != pad);
        for seat in &mut inner.seats {
            seat.pads.retain(|(id, objects)| {
                if *id == pad {
                    objects.pad.removed();
                }
                *id != pad
            });
        }
    }

    /// Whether the client of `surface` takes the tool `tool` through
    /// tablet-v2: it holds an object of it. A client that does not is the
    /// pointer's to drive, as the compositor decides.
    #[must_use]
    pub fn takes_tool(&self, tool: ToolId, surface: &WlSurface) -> bool {
        surface.client().is_some_and(|client| {
            !locked(&self.inner)
                .tool_objects(tool, &client.id())
                .is_empty()
        })
    }

    /// Moves the focus of `tool`, over `tablet`, to `surface` at `x`, `y`
    /// of it, or to none, at `time`: the client that had it told the tool
    /// left (its tip lifted first, where it was down), the client that has
    /// it told the tool came in -- each with a frame. Where the focus stays,
    /// nothing is said.
    pub fn tool_focus(&self, tool: ToolId, focus: Option<(TabletId, &WlSurface)>, time: u32) {
        let _known = self.move_tool_focus(tool, focus, time);
    }

    /// [`Self::tool_focus`]; none where `tool` is not known.
    fn move_tool_focus(
        &self,
        tool: ToolId,
        focus: Option<(TabletId, &WlSurface)>,
        time: u32,
    ) -> Option<()> {
        let mut inner = locked(&self.inner);
        let at = inner.tools.iter().position(|(id, ..)| *id == tool)?;
        let held = inner.tools.get(at)?.2.clone();
        if held.surface.as_ref() == focus.map(|(_, surface)| surface) {
            return Some(());
        }
        if let Some(client) = &held.client {
            for object in inner.tool_objects(tool, client) {
                if held.down {
                    object.up();
                }
                object.proximity_out();
                object.frame(time);
            }
        }
        let mut focused = ToolFocus::default();
        if let Some((tablet, surface)) = focus
            && let Some(client) = surface.client()
        {
            let objects = inner.tool_with_tablet(tool, tablet, &client.id());
            if !objects.is_empty() {
                let serial = self.serials.next_serial();
                // Each tool object named with the tablet object of its own
                // tablet seat.
                for (object, tablet) in objects
                    .iter()
                    .filter_map(|(object, tablet)| Some((object, tablet.as_ref()?)))
                {
                    object.proximity_in(serial.into(), tablet, surface);
                    object.frame(time);
                }
                focused.entered = Some(serial);
            }
            focused.surface = Some(surface.clone());
            focused.tablet = Some(tablet);
            focused.client = Some(client.id());
        }
        inner.tools.get_mut(at)?.2 = focused;
        Some(())
    }

    /// The axes of `tool` changed at `time`, its tip went down or up where
    /// `tip` says, and its buttons where `buttons` say: told to the client
    /// with its focus, ended by a frame. Returns the serial of a tip's down
    /// told, which a popup's grab may name.
    #[must_use = "the serial is what a popup's grab may name"]
    pub fn tool_frame(
        &self,
        tool: ToolId,
        time: u32,
        axes: &Axes,
        tip: Option<bool>,
        buttons: &[(u32, bool)],
    ) -> Option<Serial> {
        let mut inner = locked(&self.inner);
        let at = inner.tools.iter().position(|(id, ..)| *id == tool)?;
        let focus = inner.tools.get(at)?.2.clone();
        // Its client, though the surface is gone: a button let go as the
        // tool leaves is told it.
        let client = focus.client.clone()?;
        let objects = inner.tool_objects(tool, &client);
        if objects.is_empty() || focus.entered.is_none() {
            return None;
        }
        let mut serial = None;
        let down = tip.unwrap_or(focus.down);
        if tip == Some(true) && !focus.down {
            serial = Some(self.serials.next_serial());
        }
        let button_serial = (!buttons.is_empty()).then(|| self.serials.next_serial());
        for object in &objects {
            send_axes(object, axes);
            match (tip, focus.down, serial) {
                (Some(true), false, Some(serial)) => object.down(serial.into()),
                (Some(false), true, _) => object.up(),
                _ => {}
            }
            if let Some(button_serial) = button_serial {
                for (button, pressed) in buttons {
                    let state = if *pressed {
                        zwp_tablet_tool_v2::ButtonState::Pressed
                    } else {
                        zwp_tablet_tool_v2::ButtonState::Released
                    };
                    object.button(button_serial.into(), *button, state);
                }
            }
            object.frame(time);
        }
        inner.tools.get_mut(at)?.2.down = down;
        serial.or(button_serial)
    }

    /// Moves the focus of `pad` to `surface`, or to none: the client that
    /// had it told the pad left, the client that has it told it entered,
    /// with the pad's tablet.
    pub fn pad_focus(&self, pad: PadId, surface: Option<&WlSurface>) {
        let _known = self.move_pad_focus(pad, surface);
    }

    /// [`Self::pad_focus`]; none where `pad` is not known.
    fn move_pad_focus(&self, pad: PadId, surface: Option<&WlSurface>) -> Option<()> {
        let mut inner = locked(&self.inner);
        let at = inner.pads.iter().position(|(id, ..)| *id == pad)?;
        if inner.pads.get(at)?.2.as_ref() == surface {
            return Some(());
        }
        let tablet = inner.tablet_of(pad);
        if let Some(old) = inner.pads.get_mut(at)?.2.take().filter(Resource::is_alive)
            && let Some(client) = old.client()
        {
            let serial = self.serials.next_serial();
            for objects in pad_objects(&inner, pad, &client.id()) {
                objects.pad.leave(serial.into(), &old);
            }
        }
        if let Some(surface) = surface
            && let Some(client) = surface.client()
            && let Some(tablet) = tablet
        {
            let serial = self.serials.next_serial();
            let groups = &inner.pads.get(at)?.1.groups;
            for (seat, named) in inner
                .seats_of(&client.id())
                .filter_map(|seat| Some((seat, seat.tablet(tablet)?)))
            {
                for (_, objects) in seat
                    .pads
                    .iter()
                    .filter(|(id, objects)| *id == pad && objects.pad.is_alive())
                {
                    objects.pad.enter(serial.into(), &named, surface);
                    // Each group's mode after the entry, as tablet-v2 asks:
                    // at no time of a switch, the entry's serial.
                    for (group, info) in objects.groups.iter().zip(groups) {
                        group.group.mode_switch(0, serial.into(), info.mode);
                    }
                }
            }
        }
        inner.pads.get_mut(at)?.2 = surface.cloned();
        Some(())
    }

    /// A button of `pad` pressed or released at `time`: told to the client
    /// with its focus.
    pub fn pad_button(&self, pad: PadId, time: u32, button: u32, pressed: bool) {
        let state = if pressed {
            zwp_tablet_pad_v2::ButtonState::Pressed
        } else {
            zwp_tablet_pad_v2::ButtonState::Released
        };
        self.with_pad_focus(pad, |objects| objects.pad.button(time, button, state));
    }

    /// A ring, strip or dial of `pad` moved at `time`, by a finger:
    /// told to the client with its focus, ended by its frame.
    pub fn pad_control(&self, pad: PadId, time: u32, control: Control) {
        self.with_pad_focus(pad, |objects| {
            let groups = &objects.groups;
            match control {
                Control::Ring { index, angle } => {
                    if let Some(ring) = groups.iter().flat_map(|group| &group.rings).nth(index) {
                        ring.source(zwp_tablet_pad_ring_v2::Source::Finger);
                        match angle {
                            Some(degrees) => ring.angle(degrees),
                            None => ring.stop(),
                        }
                        ring.frame(time);
                    }
                }
                Control::Strip { index, position } => {
                    if let Some(strip) = groups.iter().flat_map(|group| &group.strips).nth(index) {
                        strip.source(zwp_tablet_pad_strip_v2::Source::Finger);
                        match position {
                            Some(position) => strip.position(position),
                            None => strip.stop(),
                        }
                        strip.frame(time);
                    }
                }
                Control::Dial { index, value120 } => {
                    if let Some(dial) = groups.iter().flat_map(|group| &group.dials).nth(index) {
                        dial.delta(value120);
                        dial.frame(time);
                    }
                }
            }
        });
    }

    /// The group `group` of `pad` switched to `mode` at `time`: kept, to be
    /// told after each entry, and told to the client with the pad's focus.
    pub fn pad_mode(&self, pad: PadId, group: usize, time: u32, mode: u32) {
        if let Some(kept) = locked(&self.inner)
            .pads
            .iter_mut()
            .find(|(id, ..)| *id == pad)
            .and_then(|(_, info, _)| info.groups.get_mut(group))
        {
            kept.mode = mode;
        }
        let serial = self.serials.next_serial();
        self.with_pad_focus(pad, |objects| {
            if let Some(group) = objects.groups.get(group) {
                group.group.mode_switch(time, serial.into(), mode);
            }
        });
    }

    /// `act` on each of `pad`'s objects of the client with its focus.
    fn with_pad_focus(&self, pad: PadId, act: impl Fn(&PadObjects)) {
        let inner = locked(&self.inner);
        let Some(client) = inner
            .pads
            .iter()
            .find(|(id, ..)| *id == pad)
            .and_then(|(.., focus)| focus.as_ref())
            .filter(|surface| surface.is_alive())
            .and_then(Resource::client)
        else {
            return;
        };
        for objects in pad_objects(&inner, pad, &client.id()) {
            act(objects);
        }
    }
}

/// Every live object set of `pad` of `client`.
fn pad_objects<'a>(inner: &'a Inner, pad: PadId, client: &'a ClientId) -> Vec<&'a PadObjects> {
    inner
        .seats_of(client)
        .flat_map(|seat| &seat.pads)
        .filter(|(id, objects)| *id == pad && objects.pad.is_alive())
        .map(|(_, objects)| objects)
        .collect()
}

/// `axes` told to `object`, each that changed.
fn send_axes(object: &ZwpTabletToolV2, axes: &Axes) {
    if let Some((x, y)) = axes.position {
        object.motion(x, y);
    }
    if let Some(pressure) = axes.pressure {
        object.pressure(pressure);
    }
    if let Some(distance) = axes.distance {
        object.distance(distance);
    }
    if let Some((x, y)) = axes.tilt {
        object.tilt(x, y);
    }
    if let Some(degrees) = axes.rotation {
        object.rotation(degrees);
    }
    if let Some(position) = axes.slider {
        object.slider(position);
    }
    if let Some((degrees, clicks)) = axes.wheel {
        object.wheel(degrees, clicks);
    }
}

/// The handle of the display `seat` is on, and its client.
fn handle_of(seat: &ZwpTabletSeatV2) -> Option<(DisplayHandle, Client)> {
    Some((
        DisplayHandle::from(seat.handle().upgrade()?),
        seat.client()?,
    ))
}

/// `tablet` handed to `seat`, described: its object.
fn hand_tablet<D>(
    seat: &ZwpTabletSeatV2,
    tablet: &TabletInfo,
    inner: &Weak<Mutex<Inner>>,
) -> Option<ZwpTabletV2>
where
    D: Dispatch<ZwpTabletV2, TabletObjectData> + 'static,
{
    let (handle, client) = handle_of(seat)?;
    let object = client
        .create_resource::<ZwpTabletV2, TabletObjectData, D>(
            &handle,
            seat.version(),
            TabletObjectData {
                inner: Weak::clone(inner),
            },
        )
        .ok()?;
    seat.tablet_added(&object);
    object.name(tablet.name.clone());
    object.id(tablet.vendor, tablet.product);
    object.path(tablet.path.clone());
    if let Some(bus) = tablet.bus
        && object.version() >= zwp_tablet_v2::EVENT_BUSTYPE_SINCE
    {
        object.bustype(bus);
    }
    object.done();
    Some(object)
}

/// `tool` handed to `seat`, described: its object.
fn hand_tool<D>(
    seat: &ZwpTabletSeatV2,
    tool: ToolId,
    info: &ToolInfo,
    inner: &Weak<Mutex<Inner>>,
) -> Option<ZwpTabletToolV2>
where
    D: Dispatch<ZwpTabletToolV2, ToolData> + 'static,
{
    let (handle, client) = handle_of(seat)?;
    let object = client
        .create_resource::<ZwpTabletToolV2, ToolData, D>(
            &handle,
            seat.version(),
            ToolData {
                inner: Weak::clone(inner),
                tool,
            },
        )
        .ok()?;
    seat.tool_added(&object);
    object.type_(info.kind);
    if info.serial != 0 {
        object.hardware_serial(high(info.serial), low(info.serial));
    }
    if info.wacom_id != 0 {
        object.hardware_id_wacom(high(info.wacom_id), low(info.wacom_id));
    }
    for capability in &info.capabilities {
        object.capability(*capability);
    }
    object.done();
    Some(object)
}

/// The upper 32 bits of `value`.
fn high(value: u64) -> u32 {
    u32::try_from(value >> 32).unwrap_or_default()
}

/// The lower 32 bits of `value`.
fn low(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).unwrap_or_default()
}

/// `pad` handed to `seat`, with each group and its controls: its objects.
fn hand_pad<D>(
    seat: &ZwpTabletSeatV2,
    info: &PadInfo,
    inner: &Weak<Mutex<Inner>>,
) -> Option<PadObjects>
where
    D: Dispatch<ZwpTabletPadV2, TabletObjectData>
        + Dispatch<ZwpTabletPadGroupV2, TabletObjectData>
        + Dispatch<ZwpTabletPadRingV2, TabletObjectData>
        + Dispatch<ZwpTabletPadStripV2, TabletObjectData>
        + Dispatch<ZwpTabletPadDialV2, TabletObjectData>
        + 'static,
{
    let (handle, client) = handle_of(seat)?;
    let version = seat.version();
    let data = || TabletObjectData {
        inner: Weak::clone(inner),
    };
    let pad = client
        .create_resource::<ZwpTabletPadV2, TabletObjectData, D>(&handle, version, data())
        .ok()?;
    seat.pad_added(&pad);
    let mut groups = Vec::new();
    for described in &info.groups {
        let group = client
            .create_resource::<ZwpTabletPadGroupV2, TabletObjectData, D>(&handle, version, data())
            .ok()?;
        pad.group(&group);
        group.buttons(
            described
                .buttons
                .iter()
                .flat_map(|button| button.to_ne_bytes())
                .collect(),
        );
        let mut objects = GroupObjects {
            group: group.clone(),
            rings: Vec::new(),
            strips: Vec::new(),
            dials: Vec::new(),
        };
        for _ in 0..described.rings {
            let ring = client
                .create_resource::<ZwpTabletPadRingV2, TabletObjectData, D>(
                    &handle,
                    version,
                    data(),
                )
                .ok()?;
            group.ring(&ring);
            objects.rings.push(ring);
        }
        for _ in 0..described.strips {
            let strip = client
                .create_resource::<ZwpTabletPadStripV2, TabletObjectData, D>(
                    &handle,
                    version,
                    data(),
                )
                .ok()?;
            group.strip(&strip);
            objects.strips.push(strip);
        }
        if version >= zwp_tablet_pad_group_v2::EVENT_DIAL_SINCE {
            for _ in 0..described.dials {
                let dial = client
                    .create_resource::<ZwpTabletPadDialV2, TabletObjectData, D>(
                        &handle,
                        version,
                        data(),
                    )
                    .ok()?;
                group.dial(&dial);
                objects.dials.push(dial);
            }
        }
        group.modes(described.modes);
        group.done();
        groups.push(objects);
    }
    pad.path(info.path.clone());
    pad.buttons(info.buttons);
    pad.done();
    Some(PadObjects { pad, groups })
}

impl<D> GlobalDispatch<ZwpTabletManagerV2, TabletManagerData, D> for TabletState
where
    D: GlobalDispatch<ZwpTabletManagerV2, TabletManagerData>
        + Dispatch<ZwpTabletManagerV2, TabletManagerData>
        + Make<ZwpTabletManagerV2, TabletManagerData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpTabletManagerV2>,
        global_data: &TabletManagerData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                TabletManagerData {
                    inner: Arc::clone(&global_data.inner),
                    serials: Arc::clone(&global_data.serials),
                },
            )
            .1
    }
}

impl<D> Dispatch<ZwpTabletManagerV2, TabletManagerData, D> for TabletState
where
    D: Dispatch<ZwpTabletManagerV2, TabletManagerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpTabletManagerV2,
        request: zwp_tablet_manager_v2::Request,
        _data: &TabletManagerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the seats it made live on.
            zwp_tablet_manager_v2::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpTabletManagerV2, TabletManagerData, D> for TabletState
where
    D: Dispatch<ZwpTabletSeatV2, TabletObjectData>
        + Dispatch<ZwpTabletV2, TabletObjectData>
        + Dispatch<ZwpTabletToolV2, ToolData>
        + Dispatch<ZwpTabletPadV2, TabletObjectData>
        + Dispatch<ZwpTabletPadGroupV2, TabletObjectData>
        + Dispatch<ZwpTabletPadRingV2, TabletObjectData>
        + Dispatch<ZwpTabletPadStripV2, TabletObjectData>
        + Dispatch<ZwpTabletPadDialV2, TabletObjectData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ZwpTabletManagerV2,
        making: zwp_tablet_manager_v2::Making,
        data: &TabletManagerData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_tablet_manager_v2::Making::GetTabletSeat { tablet_seat, .. } = making;
        let count = locked(&data.inner).seat_count.clone();
        let Some(ticket) = count.take(&client.id()) else {
            return refuse(data_init, tablet_seat, count.bound(), Ending::NoMemory);
        };
        let (object, taken) = data_init.init(
            tablet_seat,
            TabletObjectData {
                inner: Arc::downgrade(&data.inner),
            },
        );
        let mut inner = locked(&data.inner);
        let weak = Arc::downgrade(&data.inner);
        let mut seat = TabletSeat {
            object: object.clone(),
            tablets: Vec::new(),
            tools: Vec::new(),
            pads: Vec::new(),
            _ticket: ticket,
        };
        for (id, info) in &inner.tablets {
            seat.tablets
                .extend(hand_tablet::<D>(&object, info, &weak).map(|tablet| (*id, tablet)));
        }
        for (id, info, _) in &inner.tools {
            seat.tools
                .extend(hand_tool::<D>(&object, *id, info, &weak).map(|tool| (*id, tool)));
        }
        for (id, info, _) in &inner.pads {
            seat.pads
                .extend(hand_pad::<D>(&object, info, &weak).map(|pad| (*id, pad)));
        }
        enter_present(&seat, &mut inner, &client.id(), &data.serials);
        inner.seats.push(seat);
        taken
    }
}

/// What has a focus on a surface of `client` already, told to its new
/// tablet `seat` at once -- as a keyboard made by the focused client is
/// told it entered --: each pad's entry, then its groups' modes; each
/// tool's coming in, its tip after it where it is down.
fn enter_present(seat: &TabletSeat, inner: &mut Inner, client: &ClientId, serials: &SerialCounter) {
    let of_client = |surface: &WlSurface| {
        surface.is_alive() && surface.client().is_some_and(|its| its.id() == *client)
    };
    for (pad, info, surface) in inner.pads.iter().filter_map(|(pad, info, focus)| {
        Some((
            *pad,
            info,
            focus.as_ref().filter(|surface| of_client(surface))?,
        ))
    }) {
        let _entered = enter_pad(seat, pad, info, surface, serials);
    }
    for (tool, _, focus) in inner
        .tools
        .iter_mut()
        .filter(|(.., focus)| focus.surface.as_ref().is_some_and(of_client))
    {
        let _entered = enter_tool(seat, *tool, focus, serials);
    }
}

/// `seat`'s object of `pad`, described by `info`, told it entered
/// `surface`, then each group's mode; none where the seat has no object of
/// it or of its tablet.
fn enter_pad(
    seat: &TabletSeat,
    pad: PadId,
    info: &PadInfo,
    surface: &WlSurface,
    serials: &SerialCounter,
) -> Option<()> {
    let named = seat.tablet(info.tablet)?;
    let (_, objects) = seat.pads.iter().find(|(id, _)| *id == pad)?;
    let serial = serials.next_serial();
    objects.pad.enter(serial.into(), &named, surface);
    for (group, described) in objects.groups.iter().zip(&info.groups) {
        group.group.mode_switch(0, serial.into(), described.mode);
    }
    Some(())
}

/// `seat`'s object of `tool` told it came in where `focus` is, its tip
/// down where it is, and the entry kept as the focus's latest; none where
/// the seat has no object of it or of its tablet.
fn enter_tool(
    seat: &TabletSeat,
    tool: ToolId,
    focus: &mut ToolFocus,
    serials: &SerialCounter,
) -> Option<()> {
    let surface = focus.surface.as_ref()?;
    let named = seat.tablet(focus.tablet?)?;
    let (_, object) = seat.tools.iter().find(|(id, _)| *id == tool)?;
    let serial = serials.next_serial();
    object.proximity_in(serial.into(), &named, surface);
    if focus.down {
        object.down(serials.next_serial().into());
    }
    object.frame(0);
    focus.entered = Some(serial);
    Some(())
}

/// Forgets `gone`, an object of the state `inner` just destroyed -- not
/// yet dead while its destructor is dispatched --, and every other no
/// longer alive; none where the state is gone with the display.
fn forget_destroyed(inner: &Weak<Mutex<Inner>>, gone: &ObjectId) -> Option<()> {
    let inner = inner.upgrade()?;
    let mut inner = locked(&inner);
    inner.seats.retain(|seat| kept(&seat.object, gone));
    for seat in &mut inner.seats {
        seat.tablets.retain(|(_, object)| kept(object, gone));
        seat.tools.retain(|(_, object)| kept(object, gone));
        seat.pads.retain(|(_, objects)| kept(&objects.pad, gone));
        for (_, objects) in &mut seat.pads {
            objects.groups.retain(|group| kept(&group.group, gone));
            for group in &mut objects.groups {
                group.rings.retain(|ring| kept(ring, gone));
                group.strips.retain(|strip| kept(strip, gone));
                group.dials.retain(|dial| kept(dial, gone));
            }
        }
    }
    Some(())
}

/// Whether `object` is kept: it is not `gone`, and it lives.
fn kept(object: &impl Resource, gone: &ObjectId) -> bool {
    object.id() != *gone && object.is_alive()
}

/// The tablet seat's, a tablet's, a pad's and its group's, ring's, strip's
/// and dial's dispatch, one for all: each has its destructor, and the
/// pad's controls their feedback, which atomos does not show; each is
/// forgotten once destroyed.
impl<D, R> Dispatch<R, TabletObjectData, D> for TabletState
where
    R: Resource + 'static,
    D: Dispatch<R, TabletObjectData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _object: &R,
        _request: R::Request,
        _data: &TabletObjectData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // A destroy, which the destructor below forgets, or a feedback,
        // which nothing shows.
    }

    fn destroyed(_state: &mut D, _client: ClientId, object: &R, data: &TabletObjectData) {
        let _ = forget_destroyed(&data.inner, &object.id());
    }
}

impl<D> Dispatch<ZwpTabletToolV2, ToolData, D> for TabletState
where
    D: Dispatch<ZwpTabletToolV2, ToolData> + TabletHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        object: &ZwpTabletToolV2,
        request: zwp_tablet_tool_v2::Request,
        data: &ToolData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let zwp_tablet_tool_v2::Request::SetCursor {
            serial,
            surface,
            hotspot_x,
            hotspot_y,
        } = request
        else {
            return;
        };
        if let Some(surface) = &surface
            && give_role(surface, Role::Cursor).is_err()
        {
            object.post_error(
                zwp_tablet_tool_v2::Error::Role,
                "the cursor's surface already has another role",
            );
            return;
        }
        let focused = data.inner.upgrade().is_some_and(|inner| {
            locked(&inner)
                .tools
                .iter()
                .find(|(id, ..)| *id == data.tool)
                .is_some_and(|(.., focus)| {
                    focus
                        .entered
                        .is_some_and(|entered| Serial::from(serial).is_no_older_than(entered))
                        && focus
                            .surface
                            .as_ref()
                            .and_then(Resource::client)
                            .is_some_and(|its| its.id() == client.id())
                })
        });
        if !focused {
            return;
        }
        state.tool_cursor(
            data.tool,
            surface.map_or(CursorImage::Hidden, |surface| CursorImage::Surface {
                surface,
                hotspot: Point::new(hotspot_x, hotspot_y),
            }),
        );
    }

    fn destroyed(_state: &mut D, _client: ClientId, object: &ZwpTabletToolV2, data: &ToolData) {
        let _ = forget_destroyed(&data.inner, &object.id());
    }
}

/// Delegates tablet-v2's interfaces to [`TabletState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_tablet {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_manager_v2::ZwpTabletManagerV2: $crate::tablet::TabletManagerData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_manager_v2::ZwpTabletManagerV2: $crate::tablet::TabletManagerData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_manager_v2::ZwpTabletManagerV2: $crate::tablet::TabletManagerData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_seat_v2::ZwpTabletSeatV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_v2::ZwpTabletV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::ZwpTabletToolV2: $crate::tablet::ToolData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_pad_v2::ZwpTabletPadV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_pad_group_v2::ZwpTabletPadGroupV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_pad_ring_v2::ZwpTabletPadRingV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_pad_strip_v2::ZwpTabletPadStripV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tablet::server::zwp_tablet_pad_dial_v2::ZwpTabletPadDialV2: $crate::tablet::TabletObjectData] => $crate::tablet::TabletState);
    };
}
