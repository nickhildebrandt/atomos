// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/selection/data_device/device.rs`,
//! `src/wayland/selection/data_device/mod.rs`,
//! `src/wayland/selection/data_device/source.rs`; rewritten for atomos, the
//! offers, the clipboard and drag and drop atomos's own.
//!
//! `wl_data_device_manager`, `wl_data_source`, `wl_data_device` and
//! `wl_data_offer`: copy and paste through the clipboard, and drag and
//! drop.
//!
//! **The clipboard** is one of the seat's two selections, served by the
//! one implementation of [`crate::selection`]: offered to the client with
//! the keyboard's focus alone, set only by that client for its own input,
//! its data passed from the source's client to the receiving one by the
//! receiver's descriptor, never through the compositor (rules R22.37).
//!
//! **A drag** is started by a client for its press of a button on its own
//! surface (`start_drag`, granted by [`DataDeviceHandler::grants_drag`]),
//! and from then on the pointer is the drag's until the last button is let
//! go: the compositor names the surface under the pointer
//! ([`SeatState::drag_to`]), and that surface's client alone is told the
//! drag entered, moved and left, with an offer of the source made for it.
//! Let go over a client that accepted a mime type and an action
//! ([`SeatState::drop_drag`]), the drag is dropped there; anywhere else it
//! is cancelled. Version 3's negotiation of actions is the protocol's:
//! the source's actions and the target's meet, the target's preferred one
//! is chosen where both have it, else the first of copy, move and ask they
//! share (Mutter's `data_offer_choose_action`); a client older than version
//! 3 copies. A drag ends cleanly when its source goes or the session locks
//! ([`SeatState::cancel_drag`]): the target is told it left, and the
//! source that it was cancelled.
//!
//! Each refusal wayland.xml names is made, and ends its client: an action
//! outside the enumeration or actions set twice (`invalid_action_mask`), a
//! preferred action not one of those taken (`invalid_action`), a
//! drag-and-drop source made the selection (`invalid_source`), an icon with
//! another role (`role`), a finish too early (`invalid_finish`), a request
//! on a finished offer (`invalid_offer`) -- all but `used_source`, which
//! wayland.xml leaves optional (reusing a source "may send" it): clients
//! do reuse sources, and ending them for it gains nothing. The mime types
//! a source offers are bounded ([`crate::quota`]), and a `receive` is
//! passed on only while its offer is still live.

use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_device_v1::ExtDataControlDeviceV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::ExtDataControlOfferV1;
use atomos_wayland_protocols::wayland::server::wl_data_device::{self, WlDataDevice};
use atomos_wayland_protocols::wayland::server::wl_data_device_manager::{
    self, DndAction, WlDataDeviceManager,
};
use atomos_wayland_protocols::wayland::server::wl_data_offer::{self, WlDataOffer};
use atomos_wayland_protocols::wayland::server::wl_data_source::{self, WlDataSource};
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{IMPLEMENTATION, Role, give_role, role};
use crate::data_control::Held;
use crate::locking::locked;
use crate::quota::{Ending, refuse};
use crate::retained::{Kept, Retained, RetainedHandler, put};
use crate::seat::{Inner, SeatData, SeatState};
use crate::selection::{
    self, Answer, Judged, Offered, Protocol, SelectionHandler, Source, may_be_offered,
};
use crate::serial::Serial;

/// The version of `wl_data_device_manager` served: 4, with drag-and-drop
/// actions and the manager's release.
pub const DATA_DEVICE_MANAGER_VERSION: u32 = 4;

/// The `wl_data_device_manager` global.
#[derive(Debug)]
pub struct DataDeviceState {
    global: GlobalId,
}

impl DataDeviceState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WlDataDeviceManager, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, WlDataDeviceManager, ()>(DATA_DEVICE_MANAGER_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What the compositor is asked and told by the data device, besides what
/// a selection asks ([`SelectionHandler`]).
pub trait DataDeviceHandler: SelectionHandler {
    /// Whether `client` may start a drag from its surface `origin` for its
    /// press of `serial`: the press of a button the client was told of,
    /// still held, which began the pointer's implicit grab on `origin`'s
    /// window.
    fn grants_drag(&self, client: &ClientId, origin: &WlSurface, serial: Serial) -> bool;

    /// A drag from `origin` for the press of `serial` was refused, the
    /// source told it was cancelled: what the compositor says of it.
    fn drag_refused(&mut self, origin: &WlSurface, serial: Serial);

    /// A drag began: the pointer is the drag's until it is dropped or
    /// cancelled, its icon ([`SeatState::drag_icon`]) drawn at it.
    fn drag_started(&mut self);

    /// The drag ended without the compositor: its source went.
    fn drag_ended(&mut self);
}

/// What a `wl_data_source` carries: what its client said of it.
#[derive(Debug, Default)]
pub struct DataSourceData {
    inner: Mutex<SourceState>,
}

#[derive(Debug, Default)]
struct SourceState {
    offered: Offered,
    actions: Option<DndAction>,
    /// Whether a drag was asked for with it: its actions are set before.
    dragged: bool,
}

impl DataSourceData {
    /// The mime types the source offers, in the order they were offered,
    /// each once.
    #[must_use]
    pub fn mime_types(&self) -> Vec<WireString> {
        locked(&self.inner).offered.types().to_vec()
    }

    /// The drag-and-drop actions the source takes; `None` until its client
    /// says, which makes it a drag-and-drop source.
    #[must_use]
    pub fn actions(&self) -> Option<DndAction> {
        locked(&self.inner).actions
    }

    /// The seat the source is used on, from now on told when it goes.
    fn used_on(&self, seat: &Arc<Mutex<Inner>>) {
        locked(&self.inner).offered.seat = Some(Arc::downgrade(seat));
    }
}

/// The actions `source` takes in a drag: those it set, or copying for a
/// client older than version 3, which can set none (Mutter's
/// `meta_wayland_data_source_get_actions`).
fn source_actions(source: &WlDataSource) -> DndAction {
    let set = source
        .data::<DataSourceData>()
        .and_then(DataSourceData::actions);
    match set {
        Some(actions) => actions,
        None if source.version() < wl_data_source::REQUEST_SET_ACTIONS_SINCE => DndAction::COPY,
        None => DndAction::NONE,
    }
}

/// How an offer is made: the compositor's state type's, so that the seat
/// can make one for the device of a client the focus moves to.
type Introduce = fn(&WlDataDevice, Offering<'_>) -> Option<WlDataOffer>;

/// What a `wl_data_device` carries: the seat it is for, that seat's
/// shared state, and how offers are made on it.
#[derive(Debug)]
pub struct DataDeviceData {
    seat: WlSeat,
    shared: SeatData,
    introduce: Introduce,
}

impl DataDeviceData {
    /// The seat the device is for.
    #[must_use]
    pub fn seat(&self) -> &WlSeat {
        &self.seat
    }
}

/// What an offer is made of.
#[derive(Debug, Clone, Copy)]
enum Offering<'a> {
    /// The clipboard's source.
    Selection(&'a Source<WlDataSource>),
    /// The source of a drag over a surface of the offer's client.
    Drag(&'a WlDataSource),
}

/// What a `wl_data_offer` carries: the seat whose selection or drag it is
/// of, and what it offers.
#[derive(Debug)]
pub struct DataOfferData {
    seat: Weak<Mutex<Inner>>,
    of: Of,
}

/// What an offer offers.
#[derive(Debug)]
enum Of {
    /// The clipboard's source: a client's, or the clipboard history's.
    Selection(Source<WlDataSource>),
    /// A drag's source, and how far the drag went with this offer.
    Drag(WlDataSource, Mutex<DragOffer>),
}

impl Of {
    /// How far the drag went with the offer, where it is a drag's.
    const fn drag(&self) -> Option<&Mutex<DragOffer>> {
        match self {
            Self::Drag(_, drag) => Some(drag),
            Self::Selection(_) => None,
        }
    }
}

/// How far a drag went with one offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The drag is over the offer's surface.
    Over,
    /// The drag left the surface, or was cancelled: the offer is inert.
    Left,
    /// The drag was dropped on the surface: data may be received until
    /// the target finishes.
    Dropped,
    /// The target finished: the offer is done with.
    Finished,
}

/// What a drag's target said through one offer: the mime type it accepts,
/// the actions it takes and prefers, and the action chosen from them.
#[derive(Debug)]
struct DragOffer {
    stage: Stage,
    /// The mime type accepted, kept counted against the target's
    /// [`crate::quota::RETAINED_BYTES`]: an offer outlives its drag until its
    /// client destroys it.
    accepted: Option<Kept<WireString>>,
    actions: DndAction,
    preferred: DndAction,
    chosen: DndAction,
}

impl Default for DragOffer {
    fn default() -> Self {
        Self {
            stage: Stage::Over,
            accepted: None,
            actions: DndAction::NONE,
            preferred: DndAction::NONE,
            chosen: DndAction::NONE,
        }
    }
}

/// The action chosen where a source takes `offered` and a target takes
/// `taken`, preferring `preferred`: the preferred one where both take it,
/// else the first of copy, move and ask both take, else none.
#[must_use]
pub fn choose_action(offered: DndAction, taken: DndAction, preferred: DndAction) -> DndAction {
    let shared = offered & taken;
    if !preferred.is_empty() && shared.contains(preferred) {
        return preferred;
    }
    [DndAction::COPY, DndAction::MOVE, DndAction::ASK]
        .into_iter()
        .find(|action| shared.contains(*action))
        .unwrap_or(DndAction::NONE)
}

/// The clipboard's protocol, as a selection serves it.
#[derive(Debug)]
pub(crate) struct Clipboard;

impl Protocol for Clipboard {
    type Source = WlDataSource;
    type Device = WlDataDevice;
    type Offer = WlDataOffer;

    const DEVICES: &'static str = "data devices of one client on a seat";
    const NONE_ON_LEAVING: bool = false;

    const FIELD_KEPT_TO_ITS_CLIENT: bool = false;

    fn introduce(device: &WlDataDevice, source: &Source<WlDataSource>) -> Option<WlDataOffer> {
        let data = device.data::<DataDeviceData>()?;
        (data.introduce)(device, Offering::Selection(source))
    }

    fn selection(device: &WlDataDevice, offer: Option<&WlDataOffer>) {
        device.selection(offer);
    }

    fn control_selection(device: &ExtDataControlDeviceV1, offer: Option<&ExtDataControlOfferV1>) {
        device.selection(offer);
    }

    fn held(source: &Source<WlDataSource>) -> Held {
        Held::Clipboard(source.clone())
    }

    fn cancelled(source: &WlDataSource) {
        source.cancelled();
    }

    /// From version 3, as wayland.xml has it: an older source is told
    /// `cancelled` "only ... if the data source was replaced by another",
    /// and so is told nothing of a refusal, as of a drag's end (`cancel`).
    fn refused(source: &WlDataSource) {
        cancel(Some(source));
    }

    fn mime_types(source: &WlDataSource) -> Vec<WireString> {
        source
            .data::<DataSourceData>()
            .map_or_default(DataSourceData::mime_types)
    }

    fn offers(source: &WlDataSource, mime_type: &str) -> bool {
        source
            .data::<DataSourceData>()
            .is_some_and(|data| locked(&data.inner).offered.holds(mime_type))
    }

    fn send(source: &WlDataSource, mime_type: WireString, fd: std::os::fd::BorrowedFd<'_>) {
        source.send(mime_type, fd);
    }

    fn of(selections: &mut selection::Selections) -> &mut selection::Selection<Self> {
        &mut selections.clipboard
    }
}

/// An offer of `offering` made on `device`, its mime types -- and, for a
/// drag from version 3, the source's actions -- told after it.
fn introduce<D>(device: &WlDataDevice, offering: Offering<'_>) -> Option<WlDataOffer>
where
    D: Dispatch<WlDataOffer, DataOfferData> + 'static,
{
    let client = device.client()?;
    let handle = DisplayHandle::from(device.handle().upgrade()?);
    let seat = Arc::downgrade(device.data::<DataDeviceData>()?.shared.inner());
    let (mime_types, of) = match offering {
        Offering::Selection(source) => (
            selection::mime_types::<Clipboard>(source),
            Of::Selection(source.clone()),
        ),
        Offering::Drag(source) => (
            Clipboard::mime_types(source),
            Of::Drag(source.clone(), Mutex::new(DragOffer::default())),
        ),
    };
    let offer = client
        .create_resource::<WlDataOffer, DataOfferData, D>(
            &handle,
            device.version(),
            DataOfferData { seat, of },
        )
        .ok()?;
    device.data_offer(&offer);
    for mime_type in mime_types {
        offer.offer(mime_type);
    }
    let Offering::Drag(source) = offering else {
        return Some(offer);
    };
    if offer.version() >= wl_data_offer::EVENT_SOURCE_ACTIONS_SINCE {
        offer.source_actions(source_actions(source));
    }
    if offer.version() < wl_data_offer::REQUEST_SET_ACTIONS_SINCE {
        // A target older than version 3 sets no actions: it copies, as
        // Weston's and Mutter's `data_offer_choose_action` take it, where
        // the source copies; the source is told.
        let chosen = choose_action(source_actions(source), DndAction::COPY, DndAction::NONE);
        with_drag_offer(&offer, |held| held.chosen = chosen);
        if !chosen.is_empty() && source.version() >= wl_data_source::EVENT_ACTION_SINCE {
            source.action(chosen);
        }
    }
    Some(offer)
}

/// How a drag let go ended ([`SeatState::drop_drag`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// On the surface it was over, whose client took a type and an
    /// action: told `drop`.
    Dropped,
    /// Over no surface a client may be offered it: cancelled.
    Nowhere,
    /// On a surface whose client took no type, or no action: cancelled.
    Refused,
}

/// A drag going on: its source, if any -- none for a drag within one
/// client --, the client that started it, its icon, and the surface it is
/// over.
#[derive(Debug)]
pub(crate) struct Drag {
    source: Option<WlDataSource>,
    origin: ClientId,
    icon: Option<WlSurface>,
    target: Option<Target>,
}

/// The surface a drag is over, its client, the offers made for it, and
/// where on it the drag was last told to be.
#[derive(Debug)]
struct Target {
    surface: WlSurface,
    client: ClientId,
    offers: Vec<WlDataOffer>,
    at: (f64, f64),
}

impl Drag {
    /// Whether the client `client` may be told of this drag: any client
    /// but the lock screen for a drag with a source, the client that
    /// started it alone for one without.
    fn reaches(&self, client: &Client) -> bool {
        may_be_offered(client) && (self.source.is_some() || client.id() == self.origin)
    }
}

impl SeatState {
    /// Whether a drag goes on: the pointer is the drag's.
    #[must_use]
    pub fn is_dragging(&self) -> bool {
        locked(self.inner()).selections.drag.is_some()
    }

    /// The surface the drag going on shows under the pointer, where it has
    /// one: its corner at the pointer's point, moved as its client offsets
    /// it.
    #[must_use]
    pub fn drag_icon(&self) -> Option<WlSurface> {
        locked(self.inner())
            .selections
            .drag
            .as_ref()
            .and_then(|drag| drag.icon.clone())
    }

    /// The drag is over `target` -- a surface, and where on it -- or over
    /// none, at `time`: the surface it left is told so, the one it entered
    /// is told so with an offer of the drag's source made for its client,
    /// and the one it stays over is told it moved, where it moved -- a
    /// repick for a redraw moves nothing, as Mutter tells motion only of
    /// the pointer's. Nothing where no drag goes on.
    pub fn drag_to(&self, target: Option<(&WlSurface, f64, f64)>, time: u32) {
        let mut inner = locked(self.inner());
        let selection::Selections {
            clipboard, drag, ..
        } = &mut inner.selections;
        let Some(drag) = drag.as_mut() else {
            return;
        };
        let target = target.and_then(|(surface, x, y)| {
            let client = surface.client().filter(|client| drag.reaches(client))?;
            Some((surface, client.id(), x, y))
        });
        if let (Some(current), Some((surface, _, x, y))) = (&mut drag.target, &target)
            && current.surface == **surface
        {
            if current.at != (*x, *y) {
                current.at = (*x, *y);
                for device in clipboard.devices_of(&current.client) {
                    device.motion(time, *x, *y);
                }
            }
            return;
        }
        if let Some(left) = drag.target.take() {
            leave(
                clipboard.devices_of(&left.client),
                &left,
                drag.source.as_ref(),
            );
        }
        let Some((surface, client, x, y)) = target else {
            return;
        };
        let serial = self.serials().next_serial();
        let mut offers = Vec::new();
        for device in clipboard.devices_of(&client) {
            let offer = drag.source.as_ref().and_then(|source| {
                device
                    .data::<DataDeviceData>()
                    .and_then(|data| (data.introduce)(device, Offering::Drag(source)))
            });
            device.enter(serial.into(), surface, x, y, offer.as_ref());
            offers.extend(offer);
        }
        drag.target = Some(Target {
            surface: surface.clone(),
            client,
            offers,
            at: (x, y),
        });
    }

    /// The drag is let go: dropped on the surface it is over where its
    /// client accepted a mime type and an action -- the target told
    /// `drop`, the source `dnd_drop_performed` --, else cancelled. How it
    /// ended; nothing where no drag goes on.
    pub fn drop_drag(&self) -> Option<Dropped> {
        let mut inner = locked(self.inner());
        let selection::Selections {
            clipboard, drag, ..
        } = &mut inner.selections;
        let drag = drag.take()?;
        let Some(target) = drag.target else {
            cancel(drag.source.as_ref());
            return Some(Dropped::Nowhere);
        };
        let accepted = drag.source.is_none() || target.offers.iter().any(is_acceptable);
        if !accepted {
            leave(
                clipboard.devices_of(&target.client),
                &target,
                drag.source.as_ref(),
            );
            cancel(drag.source.as_ref());
            return Some(Dropped::Refused);
        }
        for device in clipboard.devices_of(&target.client) {
            device.drop();
        }
        for offer in &target.offers {
            with_drag_offer(offer, |held| held.stage = Stage::Dropped);
        }
        if let Some(source) = &drag.source
            && source.version() >= wl_data_source::EVENT_DND_DROP_PERFORMED_SINCE
        {
            source.dnd_drop_performed();
        }
        Some(Dropped::Dropped)
    }

    /// The drag ends without a drop: the surface it is over is told it
    /// left, and the source that it was cancelled. Nothing where no drag
    /// goes on.
    pub fn cancel_drag(&self) {
        cancel_drag(&mut locked(self.inner()).selections);
    }
}

/// The drag of `selections` cancelled, where one goes on: whether one did.
fn cancel_drag(selections: &mut selection::Selections) -> bool {
    let Some(drag) = selections.drag.take() else {
        return false;
    };
    if let Some(target) = &drag.target {
        leave(
            selections.clipboard.devices_of(&target.client),
            target,
            drag.source.as_ref(),
        );
    }
    cancel(drag.source.as_ref());
    true
}

/// Each of `devices`, of the client of `target`, told the drag left it;
/// its offers inert from now on, and `source` told no target accepts it
/// any more.
fn leave<'a>(
    devices: impl Iterator<Item = &'a WlDataDevice>,
    target: &Target,
    source: Option<&WlDataSource>,
) {
    for device in devices {
        device.leave();
    }
    let mut accepted = false;
    let mut acted = false;
    for offer in &target.offers {
        with_drag_offer(offer, |held| {
            held.stage = Stage::Left;
            accepted |= held.accepted.is_some();
            acted |= !held.chosen.is_empty();
        });
    }
    if let Some(source) = source {
        if accepted {
            source.target(None);
        }
        if acted && source.version() >= wl_data_source::EVENT_ACTION_SINCE {
            source.action(DndAction::NONE);
        }
    }
}

/// `source`, where there is one, told the drag was cancelled: from version
/// 3, as older sources are told only of being replaced.
fn cancel(source: Option<&WlDataSource>) {
    if let Some(source) = source
        && source.version() >= wl_data_source::EVENT_DND_DROP_PERFORMED_SINCE
    {
        source.cancelled();
    }
}

/// Whether the target took `offer`: a mime type accepted, and an action
/// chosen -- by the target from version 3, copying before it.
fn is_acceptable(offer: &WlDataOffer) -> bool {
    with_drag_offer(offer, |held| {
        held.accepted.is_some() && !held.chosen.is_empty()
    })
    .unwrap_or(false)
}

/// `action` done on what `offer` holds of a drag, where it is a drag's.
fn with_drag_offer<T>(offer: &WlDataOffer, action: impl FnOnce(&mut DragOffer) -> T) -> Option<T> {
    let drag = offer.data::<DataOfferData>()?.of.drag()?;
    Some(action(&mut locked(drag)))
}

impl<D> GlobalDispatch<WlDataDeviceManager, (), D> for DataDeviceState
where
    D: GlobalDispatch<WlDataDeviceManager, ()>
        + Dispatch<WlDataDeviceManager, ()>
        + Make<WlDataDeviceManager, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlDataDeviceManager>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WlDataDeviceManager, (), D> for DataDeviceState
where
    D: Dispatch<WlDataDeviceManager, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WlDataDeviceManager,
        request: wl_data_device_manager::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the backend forgets the object.
            wl_data_device_manager::Request::Release => {}
        }
    }
}

/// The words a client is ended with whose request names a `wl_seat` that
/// is none of the compositor's: `selection::seat_of`'s, and those of the
/// object the request asked for, refused with it.
pub(crate) const NO_SEAT_OF_OURS: &str = "the wl_seat is none of this compositor's seats";

impl<D> Make<WlDataDeviceManager, (), D> for DataDeviceState
where
    D: Make<WlDataDeviceManager, ()>
        + Dispatch<WlDataSource, DataSourceData>
        + Dispatch<WlDataDevice, DataDeviceData>
        + Dispatch<WlDataOffer, DataOfferData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &WlDataDeviceManager,
        making: wl_data_device_manager::Making,
        _data: &(),
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            wl_data_device_manager::Making::CreateDataSource { id } => {
                data_init.init(id, DataSourceData::default()).1
            }
            wl_data_device_manager::Making::GetDataDevice { id, seat } => {
                let Some(shared) = selection::seat_of(client, handle, &seat) else {
                    // The client was ended for the seat already: the
                    // device is refused with the same words.
                    return data_init.refuse_on_display(id, IMPLEMENTATION, NO_SEAT_OF_OURS);
                };
                let inner = Arc::clone(shared.inner());
                let ticket = match locked(&inner)
                    .selections
                    .device_ticket::<Clipboard>(&client.id())
                {
                    Ok(ticket) => ticket,
                    Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                };
                let (device, taken) = data_init.init(
                    id,
                    DataDeviceData {
                        seat,
                        shared,
                        introduce: introduce::<D>,
                    },
                );
                locked(&inner)
                    .selections
                    .add_device::<Clipboard>(device, ticket);
                taken
            }
        }
    }
}

impl<D> Dispatch<WlDataSource, DataSourceData, D> for DataDeviceState
where
    D: Dispatch<WlDataSource, DataSourceData> + DataDeviceHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        source: &WlDataSource,
        request: wl_data_source::Request,
        data: &DataSourceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_data_source::Request::Offer { mime_type } => {
                let marks = mime_type.as_str() == atomos_wayland_protocols::selection::SECRET_MARK;
                let seat = {
                    let mut held = locked(&data.inner);
                    let _kept = held
                        .offered
                        .offer(state.retained(), client, handle, mime_type);
                    held.offered.seat.clone()
                };
                if marks {
                    selection::mark_offered::<Clipboard>(&*state, client, seat.as_ref(), source);
                }
            }
            wl_data_source::Request::SetActions { dnd_actions } => {
                let mut held = locked(&data.inner);
                match dnd_actions {
                    WEnum::Value(_) if held.dragged => source.post_error(
                        wl_data_source::Error::InvalidActionMask,
                        "a data source's actions are set before its drag starts",
                    ),
                    WEnum::Value(actions) if held.actions.is_none() => held.actions = Some(actions),
                    WEnum::Value(_) => source.post_error(
                        wl_data_source::Error::InvalidActionMask,
                        "a data source's actions are set once",
                    ),
                    WEnum::Unknown(bits) => source.post_error(
                        wl_data_source::Error::InvalidActionMask,
                        format!("{bits:#x} holds an action that is none of the protocol's"),
                    ),
                }
            }
            // What the source said goes with it.
            wl_data_source::Request::Destroy => {}
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, source: &WlDataSource, data: &DataSourceData) {
        let seat = locked(&data.inner).offered.seat.clone();
        let Some(seat) = seat.as_ref().and_then(Weak::upgrade) else {
            return;
        };
        let at_us = state.monotonic_us();
        let ended = {
            let mut inner = locked(&seat);
            inner
                .selections
                .source_gone::<Clipboard>(&Source::Own(source.clone()), at_us);
            let dragged = inner
                .selections
                .drag
                .as_ref()
                .is_some_and(|drag| drag.source.as_ref() == Some(source));
            dragged && cancel_drag(&mut inner.selections)
        };
        if ended {
            state.drag_ended();
        }
    }
}

impl<D> Dispatch<WlDataDevice, DataDeviceData, D> for DataDeviceState
where
    D: Dispatch<WlDataDevice, DataDeviceData> + DataDeviceHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        device: &WlDataDevice,
        request: wl_data_device::Request,
        data: &DataDeviceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let seat = &data.shared;
        match request {
            wl_data_device::Request::SetSelection { source, serial } => {
                if let Some(dragged) = source.as_ref().filter(|source| is_drag_source(source)) {
                    dragged.post_error(
                        wl_data_source::Error::InvalidSource,
                        "a drag-and-drop source is no selection",
                    );
                    return;
                }
                let serial = Serial::from(serial);
                let offers = source.as_ref().map(Clipboard::mime_types);
                let judged = Judged::of(
                    &*state,
                    &client.id(),
                    serial,
                    offers.as_deref().unwrap_or_default(),
                );
                if let Some(data) = source
                    .as_ref()
                    .and_then(|source| source.data::<DataSourceData>())
                {
                    data.used_on(seat.inner());
                }
                let latest = seat.serials().latest();
                locked(seat.inner()).selections.request::<Clipboard>(
                    &client.id(),
                    source,
                    (serial, latest),
                    judged,
                );
            }
            wl_data_device::Request::StartDrag {
                source,
                origin,
                icon,
                serial,
            } => {
                // The role is given only to the icon of a drag that starts,
                // as Weston gives it: a refused drag leaves the surface free.
                if let Some(icon) = &icon
                    && role(icon).is_some_and(|held| held != Role::DragIcon)
                {
                    device.post_error(
                        wl_data_device::Error::Role,
                        "the drag's icon already has another role",
                    );
                    return;
                }
                let serial = Serial::from(serial);
                let granted = state.grants_drag(&client.id(), &origin, serial);
                if let Some(data) = source
                    .as_ref()
                    .and_then(|source| source.data::<DataSourceData>())
                {
                    data.used_on(seat.inner());
                    locked(&data.inner).dragged = true;
                }
                let started = {
                    let mut inner = locked(seat.inner());
                    let free = inner.selections.drag.is_none();
                    if granted && free {
                        let icon = icon.filter(|icon| give_role(icon, Role::DragIcon).is_ok());
                        inner.selections.drag = Some(Drag {
                            source: source.clone(),
                            origin: client.id(),
                            icon,
                            target: None,
                        });
                    }
                    granted && free
                };
                if started {
                    state.drag_started();
                } else {
                    // Refused: the source is told so, as Mutter tells it.
                    cancel(source.as_ref());
                    state.drag_refused(&origin, serial);
                }
            }
            // The destructor: the device is forgotten below.
            wl_data_device::Request::Release => {}
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, device: &WlDataDevice, data: &DataDeviceData) {
        locked(data.shared.inner())
            .selections
            .remove_device::<Clipboard>(device);
    }
}

impl<D> Dispatch<WlDataOffer, DataOfferData, D> for DataDeviceState
where
    D: Dispatch<WlDataOffer, DataOfferData> + RetainedHandler + SelectionHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        offer: &WlDataOffer,
        request: wl_data_offer::Request,
        data: &DataOfferData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_data_offer::Request::Receive { mime_type, fd } => {
                if is_finished(data) {
                    offer.post_error(
                        wl_data_offer::Error::InvalidOffer,
                        "a finished offer receives nothing",
                    );
                } else {
                    let (answer, source) = live_source(client, data);
                    selection::receive::<Clipboard>(
                        state,
                        client,
                        answer,
                        &source,
                        (mime_type, fd.get().as_fd()),
                    );
                }
            }
            wl_data_offer::Request::Accept { mime_type, .. } => {
                accept(state.retained(), client, handle, offer, data, mime_type);
            }
            wl_data_offer::Request::SetActions {
                dnd_actions,
                preferred_action,
            } => set_actions(offer, data, dnd_actions, preferred_action),
            wl_data_offer::Request::Finish => finish(offer, data),
            // The destructor: what follows from it is below.
            wl_data_offer::Request::Destroy => {}
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, offer: &WlDataOffer, data: &DataOfferData) {
        // A drop the target never finished is cancelled, as Weston's
        // `destroy_data_offer` cancels it -- but for a target older than
        // version 3, which has no `finish`: its drop is done once it lets
        // the offer go, and the source is told it finished.
        let Of::Drag(source, drag) = &data.of else {
            return;
        };
        let unfinished = locked(drag).stage == Stage::Dropped;
        if !unfinished || !source.is_alive() {
            return;
        }
        if offer.version() < wl_data_offer::REQUEST_FINISH_SINCE {
            if source.version() >= wl_data_source::EVENT_DND_FINISHED_SINCE {
                source.dnd_finished();
            }
        } else {
            cancel(Some(source));
        }
    }
}

/// The source of the offer of `data`, made to `client`, and how a
/// `receive` of it is answered: a selection's as the seat's clipboard
/// answers it ([`selection::still_offered`]); a drag's passed on while the
/// source lives and the drag is over its surface or was dropped there and
/// not finished, else inert.
fn live_source(client: &Client, data: &DataOfferData) -> (Answer, Source<WlDataSource>) {
    match &data.of {
        Of::Selection(source) => (
            selection::still_offered::<Clipboard>(&data.seat, source, &client.id()),
            source.clone(),
        ),
        Of::Drag(source, drag) => (
            if source.is_alive() && matches!(locked(drag).stage, Stage::Over | Stage::Dropped) {
                Answer::Forwarded
            } else {
                Answer::Inert
            },
            Source::Own(source.clone()),
        ),
    }
}

/// Whether the offer of `data` is a drag's its target finished with.
fn is_finished(data: &DataOfferData) -> bool {
    data.of
        .drag()
        .is_some_and(|drag| locked(drag).stage == Stage::Finished)
}

/// The target, `client`, accepts `mime_type`, or none, through `offer`: the
/// source is told, while the drag is over the target or dropped there. A
/// selection's offer takes it as feedback that changes nothing. The type
/// is kept counted as every value a client sizes ([`crate::retained`]):
/// past [`crate::quota::RETAINED_BYTES`], the client is ended with
/// `wl_display.no_memory` and the source told nothing.
fn accept(
    retained: &Retained,
    client: &Client,
    handle: &DisplayHandle,
    offer: &WlDataOffer,
    data: &DataOfferData,
    mime_type: Option<WireString>,
) {
    let Of::Drag(source, drag) = &data.of else {
        return;
    };
    let mut held = locked(drag);
    match held.stage {
        Stage::Finished => offer.post_error(
            wl_data_offer::Error::InvalidOffer,
            "a finished offer accepts nothing",
        ),
        Stage::Left => {}
        Stage::Over | Stage::Dropped => {
            if held.accepted.as_deref() != mime_type.as_ref()
                && put(
                    retained,
                    &mut held.accepted,
                    client,
                    handle,
                    mime_type.clone(),
                )
            {
                drop(held);
                source.target(mime_type);
            }
        }
    }
}

/// The target takes `actions` and prefers `preferred` through `offer`: each
/// refusal the protocol names, else the action chosen anew, and both sides
/// told where it changed -- the target only before the drop.
fn set_actions(
    offer: &WlDataOffer,
    data: &DataOfferData,
    actions: WEnum<DndAction>,
    preferred: WEnum<DndAction>,
) {
    let Of::Drag(source, drag) = &data.of else {
        offer.post_error(
            wl_data_offer::Error::InvalidOffer,
            "a selection's offer takes no actions",
        );
        return;
    };
    let WEnum::Value(actions) = actions else {
        offer.post_error(
            wl_data_offer::Error::InvalidActionMask,
            "the actions hold one that is none of the protocol's",
        );
        return;
    };
    let preferred = match preferred {
        WEnum::Value(preferred)
            if preferred.bits().count_ones() <= 1 && actions.contains(preferred) =>
        {
            preferred
        }
        _ => {
            offer.post_error(
                wl_data_offer::Error::InvalidAction,
                "the preferred action is not one action of those taken",
            );
            return;
        }
    };
    let mut held = locked(drag);
    if held.stage == Stage::Finished {
        offer.post_error(
            wl_data_offer::Error::InvalidOffer,
            "a finished offer takes no actions",
        );
        return;
    }
    held.actions = actions;
    held.preferred = preferred;
    let chosen = choose_action(source_actions(source), actions, preferred);
    if chosen == held.chosen || held.stage == Stage::Left {
        return;
    }
    held.chosen = chosen;
    let dropped = held.stage == Stage::Dropped;
    drop(held);
    if !dropped {
        offer.action(chosen);
    }
    if source.version() >= wl_data_source::EVENT_ACTION_SINCE {
        source.action(chosen);
    }
}

/// The target finished with `offer`: allowed once its drop came, a mime
/// type was accepted and a final action chosen -- not none and not ask
/// -- and the source told `dnd_finished`.
fn finish(offer: &WlDataOffer, data: &DataOfferData) {
    let Of::Drag(source, drag) = &data.of else {
        offer.post_error(
            wl_data_offer::Error::InvalidFinish,
            "a selection's offer is not finished",
        );
        return;
    };
    let mut held = locked(drag);
    match held.stage {
        Stage::Dropped => {}
        Stage::Finished => {
            offer.post_error(
                wl_data_offer::Error::InvalidOffer,
                "the offer was finished already",
            );
            return;
        }
        Stage::Over | Stage::Left => {
            offer.post_error(
                wl_data_offer::Error::InvalidFinish,
                "the offer is finished before its drop",
            );
            return;
        }
    }
    if held.accepted.is_none() {
        offer.post_error(
            wl_data_offer::Error::InvalidFinish,
            "the offer is finished with no mime type accepted",
        );
        return;
    }
    if held.chosen.is_empty() || held.chosen == DndAction::ASK {
        offer.post_error(
            wl_data_offer::Error::InvalidOffer,
            "the offer is finished with no final action",
        );
        return;
    }
    held.stage = Stage::Finished;
    drop(held);
    if source.version() >= wl_data_source::EVENT_DND_FINISHED_SINCE {
        source.dnd_finished();
    }
}

/// Whether `source` was made a drag-and-drop source: its actions set.
fn is_drag_source(source: &WlDataSource) -> bool {
    source
        .data::<DataSourceData>()
        .is_some_and(|data| data.actions().is_some())
}

/// Delegates the data device's interfaces to [`DataDeviceState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_data_device {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager: ()] => $crate::data_device::DataDeviceState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager: ()] => $crate::data_device::DataDeviceState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager: ()] => $crate::data_device::DataDeviceState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource: $crate::data_device::DataSourceData] => $crate::data_device::DataDeviceState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device::WlDataDevice: $crate::data_device::DataDeviceData] => $crate::data_device::DataDeviceState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_offer::WlDataOffer: $crate::data_device::DataOfferData] => $crate::data_device::DataDeviceState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::wayland::server::wl_data_device_manager::DndAction;

    use super::choose_action;

    /// Verifies: R22.37. Technique: decision-table. Oracle: specification.
    ///
    /// The protocol's rule (wayland.xml, `wl_data_offer.action`) as Mutter's
    /// `data_offer_choose_action` reads it: the preferred action where both
    /// sides take it, else the first both take in the order copy, move,
    /// ask, else none.
    #[test]
    fn the_action_chosen_is_the_preferred_one_both_take_else_the_first_shared() {
        let all = DndAction::COPY | DndAction::MOVE | DndAction::ASK;
        assert_eq!(choose_action(all, all, DndAction::MOVE), DndAction::MOVE);
        assert_eq!(choose_action(all, all, DndAction::NONE), DndAction::COPY);
        assert_eq!(
            choose_action(DndAction::MOVE | DndAction::ASK, all, DndAction::COPY),
            DndAction::MOVE
        );
        assert_eq!(
            choose_action(DndAction::ASK, DndAction::ASK, DndAction::ASK),
            DndAction::ASK
        );
        assert_eq!(
            choose_action(DndAction::COPY, DndAction::MOVE, DndAction::MOVE),
            DndAction::NONE
        );
        assert_eq!(
            choose_action(all, DndAction::NONE, DndAction::NONE),
            DndAction::NONE
        );
    }
}
