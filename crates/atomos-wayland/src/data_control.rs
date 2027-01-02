// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `ext_data_control_manager_v1` and its source, device and offer: the
//! clipboard history's view of the seat's two selections (roadmap M22.161,
//! decision 0303, items 3, 6 and 7).
//!
//! What holds, by construction:
//!
//! - **The clipboard history's role alone sees the global**
//!   ([`Privilege::DataControl`], `access::ROLES`; desktop-quality SE-17,
//!   one role for each privileged global): data-control reads whatever any
//!   program copies, whoever has the focus, so no public or sandboxed
//!   client, and no other component of the shell, is ever shown it. A bind
//!   by a guessed name ends the client as a bind of a global that does not
//!   exist (`access`).
//! - **A device is told both selections**, the clipboard's as `selection`
//!   and the primary selection's as `primary_selection`, when it is made
//!   and whenever either changes, by the one implementation of
//!   [`crate::selection`]: whatever client has the keyboard's focus, as
//!   the protocol has it.
//! - **A selection marked sensitive is told as none** (decision 0303, item
//!   7): its source offers
//!   [`atomos_wayland_protocols::selection::SECRET_MARK`], or it was set
//!   from a sensitive field. A `receive` on an offer made of a selection
//!   that is marked since asks nothing of its source. The history cannot
//!   keep what it is never given; the client with the focus is offered it
//!   as any other, so that pasting a password works.
//! - **The compositor holds no copy** (R22.37): a `receive` hands the
//!   history's descriptor to the source's client as `send`, once, and
//!   closes the compositor's copy, as every selection's does.
//! - **The history may set either selection**, with no serial -- the
//!   protocol names none -- except while the session is locked
//!   ([`SelectionHandler::grants_control`], decision 0303, item 3): a
//!   request refused is answered with `cancelled` to its source. A source
//!   is set once (`used_source`) and offers no type after it was set
//!   (`invalid_offer`), as the protocol says.
//! - **A device goes `finished` when its seat goes**, the one case the
//!   protocol names for it.

use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_device_v1::{
    self, ExtDataControlDeviceV1,
};
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_manager_v1::{
    self, ExtDataControlManagerV1,
};
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::{
    self, ExtDataControlOfferV1,
};
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_source_v1::{
    self, ExtDataControlSourceV1,
};
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_source_v1::ZwpPrimarySelectionSourceV1;
use atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::access::{Privilege, permits};
use crate::compositor::IMPLEMENTATION;
use crate::data_device::Clipboard;
use crate::locking::locked;
use crate::primary_selection::Primary;
use crate::quota::{Ending, refuse};
use crate::retained::RetainedHandler;
use crate::seat::{Inner, SeatData};
use crate::selection::{self, Offered, Protocol, SelectionHandler, Source};

/// The version of `ext_data_control_manager_v1` served: 1, the protocol's
/// only one.
pub const DATA_CONTROL_VERSION: u32 = 1;

/// The `ext_data_control_manager_v1` global.
#[derive(Debug)]
pub struct DataControlState {
    global: GlobalId,
}

impl DataControlState {
    /// The global, made on `display`, seen by the clipboard history's role
    /// alone.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<ExtDataControlManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, ExtDataControlManagerV1, ()>(DATA_CONTROL_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What an `ext_data_control_source_v1` carries: the mime types its client
/// offered, the seat it was made a selection of, and whether it was.
#[derive(Debug, Default)]
pub struct ControlSourceData {
    inner: Mutex<ControlSource>,
}

#[derive(Debug, Default)]
struct ControlSource {
    offered: Offered,
    /// Whether it was given to a `set_selection` or a
    /// `set_primary_selection`: it may be given to no other, and offers no
    /// type from then on.
    used: bool,
}

impl ControlSourceData {
    /// The mime types the source offers, in the order they were offered,
    /// each once.
    #[must_use]
    pub fn mime_types(&self) -> Vec<WireString> {
        locked(&self.inner).offered.types().to_vec()
    }

    /// The source used -- given to a `set_selection`, a
    /// `set_primary_selection` or the clipboard history's `keep` -- on
    /// `seat`, which is told when it goes: whether it was not used before,
    /// as each may be given once.
    pub(crate) fn used_on(&self, seat: Weak<Mutex<Inner>>) -> bool {
        let mut held = locked(&self.inner);
        if held.used {
            return false;
        }
        held.used = true;
        held.offered.seat = Some(seat);
        true
    }
}

/// The mime types the data-control `source` offers.
pub(crate) fn mime_types(source: &ExtDataControlSourceV1) -> Vec<WireString> {
    source
        .data::<ControlSourceData>()
        .map_or_default(ControlSourceData::mime_types)
}

/// Whether the data-control `source` offers `mime_type`.
pub(crate) fn offers(source: &ExtDataControlSourceV1, mime_type: &str) -> bool {
    source
        .data::<ControlSourceData>()
        .is_some_and(|data| locked(&data.inner).offered.holds(mime_type))
}

/// Which selection a data-control offer is of, and its source.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Held {
    /// The clipboard's.
    Clipboard(Source<WlDataSource>),
    /// The primary selection's.
    Primary(Source<ZwpPrimarySelectionSourceV1>),
}

/// How an offer is made: the compositor's state type's.
type Introduce = fn(&ExtDataControlDeviceV1, Held) -> Option<ExtDataControlOfferV1>;

/// What an `ext_data_control_device_v1` carries: the shared state of the
/// seat it is for, and how offers are made on it.
#[derive(Debug)]
pub struct ControlDeviceData {
    shared: SeatData,
    introduce: Introduce,
}

/// What an `ext_data_control_offer_v1` carries: the selection it is of
/// with its source, and the seat.
#[derive(Debug)]
pub struct ControlOfferData {
    pub(crate) held: Held,
    pub(crate) seat: Weak<Mutex<Inner>>,
}

/// A new offer of `held` introduced on the data-control `device`, its mime
/// types told: none where the device's client or display is gone.
pub(crate) fn introduce(
    device: &ExtDataControlDeviceV1,
    held: Held,
) -> Option<ExtDataControlOfferV1> {
    let data = device.data::<ControlDeviceData>()?;
    (data.introduce)(device, held)
}

/// An offer of `held` made on `device`, its mime types told after it.
fn make_offer<D>(device: &ExtDataControlDeviceV1, held: Held) -> Option<ExtDataControlOfferV1>
where
    D: Dispatch<ExtDataControlOfferV1, ControlOfferData> + 'static,
{
    let client = device.client()?;
    let handle = DisplayHandle::from(device.handle().upgrade()?);
    let seat = Arc::downgrade(device.data::<ControlDeviceData>()?.shared.inner());
    let mime_types = match &held {
        Held::Clipboard(source) => selection::mime_types::<Clipboard>(source),
        Held::Primary(source) => selection::mime_types::<Primary>(source),
    };
    let offer = client
        .create_resource::<ExtDataControlOfferV1, ControlOfferData, D>(
            &handle,
            device.version(),
            ControlOfferData { held, seat },
        )
        .ok()?;
    device.data_offer(&offer);
    for mime_type in mime_types {
        offer.offer(mime_type);
    }
    Some(offer)
}

/// Whether a data-control offer of `source`, a selection's of the protocol
/// `P` on `seat`, may still ask its source for data: the source alive,
/// still the selection, and not marked sensitive.
fn still_controlled<P: Protocol>(seat: &Weak<Mutex<Inner>>, source: &Source<P::Source>) -> bool {
    source.is_alive()
        && seat
            .upgrade()
            .is_some_and(|seat| locked(&seat).selections.serves_control::<P>(source))
}

impl<D> GlobalDispatch<ExtDataControlManagerV1, (), D> for DataControlState
where
    D: GlobalDispatch<ExtDataControlManagerV1, ()>
        + Dispatch<ExtDataControlManagerV1, ()>
        + Make<ExtDataControlManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ExtDataControlManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }

    fn can_view(client: Client, _global_data: &()) -> bool {
        permits(&client, Privilege::DataControl)
    }
}

impl<D> Dispatch<ExtDataControlManagerV1, (), D> for DataControlState
where
    D: Dispatch<ExtDataControlManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ExtDataControlManagerV1,
        request: ext_data_control_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: what the manager made stays valid.
            ext_data_control_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<ExtDataControlManagerV1, (), D> for DataControlState
where
    D: Make<ExtDataControlManagerV1, ()>
        + Dispatch<ExtDataControlSourceV1, ControlSourceData>
        + Dispatch<ExtDataControlDeviceV1, ControlDeviceData>
        + Dispatch<ExtDataControlOfferV1, ControlOfferData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ExtDataControlManagerV1,
        making: ext_data_control_manager_v1::Making,
        _data: &(),
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            ext_data_control_manager_v1::Making::CreateDataSource { id } => {
                data_init.init(id, ControlSourceData::default()).1
            }
            ext_data_control_manager_v1::Making::GetDataDevice { id, seat } => {
                let Some(shared) = selection::seat_of(client, handle, &seat) else {
                    // The client was ended for the seat already: the
                    // device is refused with the same words.
                    return data_init.refuse_on_display(
                        id,
                        IMPLEMENTATION,
                        crate::data_device::NO_SEAT_OF_OURS,
                    );
                };
                let inner = Arc::clone(shared.inner());
                let ticket = match locked(&inner).selections.control_ticket(&client.id()) {
                    Ok(ticket) => ticket,
                    Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                };
                let (device, taken) = data_init.init(
                    id,
                    ControlDeviceData {
                        shared,
                        introduce: make_offer::<D>,
                    },
                );
                locked(&inner).selections.add_control(device, ticket);
                taken
            }
        }
    }
}

impl<D> Dispatch<ExtDataControlSourceV1, ControlSourceData, D> for DataControlState
where
    D: Dispatch<ExtDataControlSourceV1, ControlSourceData>
        + RetainedHandler
        + SelectionHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        source: &ExtDataControlSourceV1,
        request: ext_data_control_source_v1::Request,
        data: &ControlSourceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            ext_data_control_source_v1::Request::Offer { mime_type } => {
                let mut held = locked(&data.inner);
                if held.used {
                    drop(held);
                    source.post_error(
                        ext_data_control_source_v1::Error::InvalidOffer,
                        "a data-control source offers no type once it was set as a selection",
                    );
                    return;
                }
                let _kept = held
                    .offered
                    .offer(state.retained(), client, handle, mime_type);
            }
            // What the source said goes with it.
            ext_data_control_source_v1::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        source: &ExtDataControlSourceV1,
        data: &ControlSourceData,
    ) {
        let seat = locked(&data.inner).offered.seat.clone();
        if let Some(seat) = seat.as_ref().and_then(Weak::upgrade) {
            let at_us = state.monotonic_us();
            let mut inner = locked(&seat);
            let gone = Source::Control(source.clone());
            inner.selections.source_gone::<Clipboard>(&gone, at_us);
            let gone = Source::Control(source.clone());
            inner.selections.source_gone::<Primary>(&gone, at_us);
            inner.selections.forget_stand_in(source);
        }
    }
}

impl<D> Dispatch<ExtDataControlDeviceV1, ControlDeviceData, D> for DataControlState
where
    D: Dispatch<ExtDataControlDeviceV1, ControlDeviceData> + SelectionHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        device: &ExtDataControlDeviceV1,
        request: ext_data_control_device_v1::Request,
        data: &ControlDeviceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let (source, primary) = match request {
            ext_data_control_device_v1::Request::SetSelection { source } => (source, false),
            ext_data_control_device_v1::Request::SetPrimarySelection { source } => (source, true),
            // The destructor: the device is forgotten below.
            ext_data_control_device_v1::Request::Destroy => return,
        };
        let seat = &data.shared;
        if let Some(data) = source
            .as_ref()
            .and_then(|source| source.data::<ControlSourceData>())
            && !data.used_on(Arc::downgrade(seat.inner()))
        {
            device.post_error(
                ext_data_control_device_v1::Error::UsedSource,
                "a data-control source is set as a selection, or given to keep, once",
            );
            return;
        }
        // A new serial, as for an input: the history's choice is newer than
        // every serial a client was handed before it.
        let granted = (
            state.grants_control().then(|| seat.serials().next_serial()),
            state.monotonic_us(),
        );
        let mut inner = locked(seat.inner());
        if primary {
            inner.selections.control::<Primary>(source, granted);
        } else {
            inner.selections.control::<Clipboard>(source, granted);
        }
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        device: &ExtDataControlDeviceV1,
        data: &ControlDeviceData,
    ) {
        locked(data.shared.inner())
            .selections
            .remove_control(device);
    }
}

impl<D> Dispatch<ExtDataControlOfferV1, ControlOfferData, D> for DataControlState
where
    D: Dispatch<ExtDataControlOfferV1, ControlOfferData> + 'static,
{
    fn request(
        _state: &mut D,
        client: &Client,
        _offer: &ExtDataControlOfferV1,
        request: ext_data_control_offer_v1::Request,
        data: &ControlOfferData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let ext_data_control_offer_v1::Request::Receive { mime_type, fd } = request else {
            // Destroy, the destructor.
            return;
        };
        match &data.held {
            Held::Clipboard(source) => selection::forward::<Clipboard>(
                still_controlled::<Clipboard>(&data.seat, source),
                &crate::access::holder_of(client),
                source,
                mime_type,
                fd.get().as_fd(),
            ),
            Held::Primary(source) => selection::forward::<Primary>(
                still_controlled::<Primary>(&data.seat, source),
                &crate::access::holder_of(client),
                source,
                mime_type,
                fd.get().as_fd(),
            ),
        }
    }
}

/// Delegates data-control's interfaces to [`DataControlState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_data_control {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_manager_v1::ExtDataControlManagerV1: ()] => $crate::data_control::DataControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_manager_v1::ExtDataControlManagerV1: ()] => $crate::data_control::DataControlState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_manager_v1::ExtDataControlManagerV1: ()] => $crate::data_control::DataControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_source_v1::ExtDataControlSourceV1: $crate::data_control::ControlSourceData] => $crate::data_control::DataControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_device_v1::ExtDataControlDeviceV1: $crate::data_control::ControlDeviceData] => $crate::data_control::DataControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::ExtDataControlOfferV1: $crate::data_control::ControlOfferData] => $crate::data_control::DataControlState);
    };
}
