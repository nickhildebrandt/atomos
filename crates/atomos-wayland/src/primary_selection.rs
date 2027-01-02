// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_primary_selection_device_manager_v1` and its source, device and
//! offer: the primary selection, the text last selected, which a middle
//! click pastes.
//!
//! It is the seat's second selection, served by the same implementation as
//! the clipboard ([`crate::selection`]): offered to the client with the
//! keyboard's focus alone, set only by that client for its own input, its
//! data passed between the two clients by the receiver's descriptor and
//! never through the compositor (rules R22.37). A source's mime types are
//! bounded as a data source's are ([`crate::quota`]). The global is public,
//! as Mutter serves it: every client with a text field takes part.

use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_device_v1::ExtDataControlDeviceV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::ExtDataControlOfferV1;
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::{
    self, ZwpPrimarySelectionDeviceManagerV1,
};
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_v1::{
    self, ZwpPrimarySelectionDeviceV1,
};
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_offer_v1::{
    self, ZwpPrimarySelectionOfferV1,
};
use atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_source_v1::{
    self, ZwpPrimarySelectionSourceV1,
};
use atomos_wayland_server::{ClientId, GlobalId};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};

use crate::compositor::IMPLEMENTATION;
use crate::data_control::Held;
use crate::locking::locked;
use crate::quota::{Ending, refuse};
use crate::retained::RetainedHandler;
use crate::seat::{Inner, SeatData};
use crate::selection::{
    self, Judged, Offered, Protocol, Selection, SelectionHandler, Selections, Source,
};
use crate::serial::Serial;

/// The version of `zwp_primary_selection_device_manager_v1` served: 1, the
/// protocol's only one.
pub const PRIMARY_SELECTION_VERSION: u32 = 1;

/// The `zwp_primary_selection_device_manager_v1` global.
#[derive(Debug)]
pub struct PrimarySelectionState {
    global: GlobalId,
}

impl PrimarySelectionState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<ZwpPrimarySelectionDeviceManagerV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, ZwpPrimarySelectionDeviceManagerV1, ()>(
                PRIMARY_SELECTION_VERSION,
                (),
            ),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `zwp_primary_selection_source_v1` carries: the mime types its
/// client offered, and the seat it was made the selection of.
#[derive(Debug, Default)]
pub struct PrimarySourceData {
    inner: Mutex<Offered>,
}

impl PrimarySourceData {
    /// The mime types the source offers, in the order they were offered,
    /// each once.
    #[must_use]
    pub fn mime_types(&self) -> Vec<WireString> {
        locked(&self.inner).types().to_vec()
    }
}

/// How an offer is made: the compositor's state type's.
type Introduce = fn(
    &ZwpPrimarySelectionDeviceV1,
    &Source<ZwpPrimarySelectionSourceV1>,
) -> Option<ZwpPrimarySelectionOfferV1>;

/// What a `zwp_primary_selection_device_v1` carries: the shared state of
/// the seat it is for, and how offers are made on it.
#[derive(Debug)]
pub struct PrimaryDeviceData {
    shared: SeatData,
    introduce: Introduce,
}

/// What a `zwp_primary_selection_offer_v1` carries: the source it offers
/// -- a client's, or the clipboard history's -- and the seat whose
/// selection it is of.
#[derive(Debug)]
pub struct PrimaryOfferData {
    source: Source<ZwpPrimarySelectionSourceV1>,
    seat: Weak<Mutex<Inner>>,
}

/// The primary selection's protocol, as a selection serves it.
#[derive(Debug)]
pub(crate) struct Primary;

impl Protocol for Primary {
    type Source = ZwpPrimarySelectionSourceV1;
    type Device = ZwpPrimarySelectionDeviceV1;
    type Offer = ZwpPrimarySelectionOfferV1;

    const DEVICES: &'static str = "primary selection devices of one client on a seat";
    const NONE_ON_LEAVING: bool = true;

    const FIELD_KEPT_TO_ITS_CLIENT: bool = true;

    fn introduce(
        device: &ZwpPrimarySelectionDeviceV1,
        source: &Source<ZwpPrimarySelectionSourceV1>,
    ) -> Option<ZwpPrimarySelectionOfferV1> {
        let data = device.data::<PrimaryDeviceData>()?;
        (data.introduce)(device, source)
    }

    fn selection(device: &ZwpPrimarySelectionDeviceV1, offer: Option<&ZwpPrimarySelectionOfferV1>) {
        device.selection(offer);
    }

    fn control_selection(device: &ExtDataControlDeviceV1, offer: Option<&ExtDataControlOfferV1>) {
        device.primary_selection(offer);
    }

    fn held(source: &Source<ZwpPrimarySelectionSourceV1>) -> Held {
        Held::Primary(source.clone())
    }

    fn cancelled(source: &ZwpPrimarySelectionSourceV1) {
        source.cancelled();
    }

    /// `cancelled`: the protocol's one word for a source that is no
    /// longer valid, in its one version.
    fn refused(source: &ZwpPrimarySelectionSourceV1) {
        source.cancelled();
    }

    fn mime_types(source: &ZwpPrimarySelectionSourceV1) -> Vec<WireString> {
        source
            .data::<PrimarySourceData>()
            .map_or_default(PrimarySourceData::mime_types)
    }

    fn offers(source: &ZwpPrimarySelectionSourceV1, mime_type: &str) -> bool {
        source
            .data::<PrimarySourceData>()
            .is_some_and(|data| locked(&data.inner).holds(mime_type))
    }

    fn send(
        source: &ZwpPrimarySelectionSourceV1,
        mime_type: WireString,
        fd: std::os::fd::BorrowedFd<'_>,
    ) {
        source.send(mime_type, fd);
    }

    fn of(selections: &mut Selections) -> &mut Selection<Self> {
        &mut selections.primary
    }
}

/// An offer of `source` made on `device`, its mime types told after it.
fn introduce<D>(
    device: &ZwpPrimarySelectionDeviceV1,
    source: &Source<ZwpPrimarySelectionSourceV1>,
) -> Option<ZwpPrimarySelectionOfferV1>
where
    D: Dispatch<ZwpPrimarySelectionOfferV1, PrimaryOfferData> + 'static,
{
    let client = device.client()?;
    let handle = DisplayHandle::from(device.handle().upgrade()?);
    let seat = Arc::downgrade(device.data::<PrimaryDeviceData>()?.shared.inner());
    let mime_types = selection::mime_types::<Primary>(source);
    let offer = client
        .create_resource::<ZwpPrimarySelectionOfferV1, PrimaryOfferData, D>(
            &handle,
            device.version(),
            PrimaryOfferData {
                source: source.clone(),
                seat,
            },
        )
        .ok()?;
    device.data_offer(&offer);
    for mime_type in mime_types {
        offer.offer(mime_type);
    }
    Some(offer)
}

impl<D> GlobalDispatch<ZwpPrimarySelectionDeviceManagerV1, (), D> for PrimarySelectionState
where
    D: GlobalDispatch<ZwpPrimarySelectionDeviceManagerV1, ()>
        + Dispatch<ZwpPrimarySelectionDeviceManagerV1, ()>
        + Make<ZwpPrimarySelectionDeviceManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpPrimarySelectionDeviceManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<ZwpPrimarySelectionDeviceManagerV1, (), D> for PrimarySelectionState
where
    D: Dispatch<ZwpPrimarySelectionDeviceManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpPrimarySelectionDeviceManagerV1,
        request: zwp_primary_selection_device_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the backend forgets the object.
            zwp_primary_selection_device_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpPrimarySelectionDeviceManagerV1, (), D> for PrimarySelectionState
where
    D: Make<ZwpPrimarySelectionDeviceManagerV1, ()>
        + Dispatch<ZwpPrimarySelectionSourceV1, PrimarySourceData>
        + Dispatch<ZwpPrimarySelectionDeviceV1, PrimaryDeviceData>
        + Dispatch<ZwpPrimarySelectionOfferV1, PrimaryOfferData>
        + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ZwpPrimarySelectionDeviceManagerV1,
        making: zwp_primary_selection_device_manager_v1::Making,
        _data: &(),
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            zwp_primary_selection_device_manager_v1::Making::CreateSource { id } => {
                data_init.init(id, PrimarySourceData::default()).1
            }
            zwp_primary_selection_device_manager_v1::Making::GetDevice { id, seat } => {
                let Some(shared) = selection::seat_of(client, handle, &seat) else {
                    return data_init.refuse_on_display(
                        id,
                        IMPLEMENTATION,
                        crate::data_device::NO_SEAT_OF_OURS,
                    );
                };
                let inner = Arc::clone(shared.inner());
                let ticket = match locked(&inner)
                    .selections
                    .device_ticket::<Primary>(&client.id())
                {
                    Ok(ticket) => ticket,
                    Err(count) => return refuse(data_init, id, &count, Ending::NoMemory),
                };
                let (device, taken) = data_init.init(
                    id,
                    PrimaryDeviceData {
                        shared,
                        introduce: introduce::<D>,
                    },
                );
                locked(&inner)
                    .selections
                    .add_device::<Primary>(device, ticket);
                taken
            }
        }
    }
}

impl<D> Dispatch<ZwpPrimarySelectionSourceV1, PrimarySourceData, D> for PrimarySelectionState
where
    D: Dispatch<ZwpPrimarySelectionSourceV1, PrimarySourceData>
        + RetainedHandler
        + SelectionHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        source: &ZwpPrimarySelectionSourceV1,
        request: zwp_primary_selection_source_v1::Request,
        data: &PrimarySourceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            zwp_primary_selection_source_v1::Request::Offer { mime_type } => {
                let marks = mime_type.as_str() == atomos_wayland_protocols::selection::SECRET_MARK;
                let seat = {
                    let mut held = locked(&data.inner);
                    let _kept = held.offer(state.retained(), client, handle, mime_type);
                    held.seat.clone()
                };
                if marks {
                    selection::mark_offered::<Primary>(&*state, client, seat.as_ref(), source);
                }
            }
            // What the source said goes with it.
            zwp_primary_selection_source_v1::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        source: &ZwpPrimarySelectionSourceV1,
        data: &PrimarySourceData,
    ) {
        let seat = locked(&data.inner).seat.clone();
        if let Some(seat) = seat.as_ref().and_then(Weak::upgrade) {
            locked(&seat)
                .selections
                .source_gone::<Primary>(&Source::Own(source.clone()), state.monotonic_us());
        }
    }
}

impl<D> Dispatch<ZwpPrimarySelectionDeviceV1, PrimaryDeviceData, D> for PrimarySelectionState
where
    D: Dispatch<ZwpPrimarySelectionDeviceV1, PrimaryDeviceData> + SelectionHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _device: &ZwpPrimarySelectionDeviceV1,
        request: zwp_primary_selection_device_v1::Request,
        data: &PrimaryDeviceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let zwp_primary_selection_device_v1::Request::SetSelection { source, serial } = request
        else {
            // Destroy, the destructor: the device is forgotten below.
            return;
        };
        let seat = &data.shared;
        let serial = Serial::from(serial);
        let offers = source.as_ref().map(Primary::mime_types);
        let judged = Judged::of(
            &*state,
            &client.id(),
            serial,
            offers.as_deref().unwrap_or_default(),
        );
        if let Some(data) = source
            .as_ref()
            .and_then(|source| source.data::<PrimarySourceData>())
        {
            locked(&data.inner).seat = Some(Arc::downgrade(seat.inner()));
        }
        let latest = seat.serials().latest();
        locked(seat.inner()).selections.request::<Primary>(
            &client.id(),
            source,
            (serial, latest),
            judged,
        );
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        device: &ZwpPrimarySelectionDeviceV1,
        data: &PrimaryDeviceData,
    ) {
        locked(data.shared.inner())
            .selections
            .remove_device::<Primary>(device);
    }
}

impl<D> Dispatch<ZwpPrimarySelectionOfferV1, PrimaryOfferData, D> for PrimarySelectionState
where
    D: Dispatch<ZwpPrimarySelectionOfferV1, PrimaryOfferData> + SelectionHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _offer: &ZwpPrimarySelectionOfferV1,
        request: zwp_primary_selection_offer_v1::Request,
        data: &PrimaryOfferData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let zwp_primary_selection_offer_v1::Request::Receive { mime_type, fd } = request else {
            // Destroy, the destructor.
            return;
        };
        let answer = selection::still_offered::<Primary>(&data.seat, &data.source, &client.id());
        selection::receive::<Primary>(
            state,
            client,
            answer,
            &data.source,
            (mime_type, fd.get().as_fd()),
        );
    }
}

/// Delegates the primary selection's interfaces to
/// [`PrimarySelectionState`] for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_primary_selection {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1: ()] => $crate::primary_selection::PrimarySelectionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1: ()] => $crate::primary_selection::PrimarySelectionState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1: ()] => $crate::primary_selection::PrimarySelectionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_source_v1::ZwpPrimarySelectionSourceV1: $crate::primary_selection::PrimarySourceData] => $crate::primary_selection::PrimarySelectionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_device_v1::ZwpPrimarySelectionDeviceV1: $crate::primary_selection::PrimaryDeviceData] => $crate::primary_selection::PrimarySelectionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::primary_selection::server::zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1: $crate::primary_selection::PrimaryOfferData] => $crate::primary_selection::PrimarySelectionState);
    };
}
