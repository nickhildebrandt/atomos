// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; cut to the protocol's bookkeeping for atomos as
// decision 0112 records.

//! `wl_data_device_manager`, `wl_data_source` and `wl_data_device`: the
//! protocol's bookkeeping of copy and paste and of drag and drop, and no
//! more. A client makes its data sources and says what each offers, and
//! asks for the selection or a drag; the compositor keeps what it said.
//!
//! **The clipboard itself comes with the seat.** Nothing is ever offered to
//! a client -- no `wl_data_offer`, no selection, no drag entering a surface
//! -- since a selection goes to the client with the keyboard's focus and a
//! drag follows the pointer, and both come with input (porting record D-3).
//! The global is here because a client refuses a display without it: GTK 4
//! asks for `wl_compositor`, `wl_shm` and `wl_data_device_manager` before
//! anything else.
//!
//! Against Smithay's module: the mime types a source offers are bounded
//! ([`quota::MIME_TYPES`], [`quota::MIME_TYPE_BYTES`]); a source's actions
//! are refused as the protocol says -- an action outside the enumeration and
//! a second `set_actions` with `invalid_action_mask`, a drag-and-drop source
//! made the selection with `invalid_source` -- where Smithay only logged
//! them. Like Smithay, a source used twice is not refused, though the
//! protocol lets a compositor say `used_source`: clients do reuse sources,
//! and ending them for it gains nothing.

use std::sync::Mutex;

use atomos_wayland_protocols::wayland::server::wl_data_device::{self, WlDataDevice};
use atomos_wayland_protocols::wayland::server::wl_data_device_manager::{
    self, DndAction, WlDataDeviceManager,
};
use atomos_wayland_protocols::wayland::server::wl_data_source::{self, WlDataSource};
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use wayland_server::backend::GlobalId;
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

use crate::compositor::exhausted;
use crate::locking::locked;
use crate::quota;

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

/// What the compositor is told by this module.
pub trait DataDeviceHandler {
    /// A client asked for `source` to be the selection, or for none; the
    /// selection is the seat's to give, which comes with input.
    fn selection_requested(&mut self, source: Option<WlDataSource>) {
        let _ = source;
    }
}

/// What a `wl_data_source` carries: what its client said of it.
#[derive(Debug, Default)]
pub struct DataSourceData {
    inner: Mutex<Source>,
}

#[derive(Debug, Default)]
struct Source {
    mime_types: Vec<String>,
    actions: Option<DndAction>,
}

impl DataSourceData {
    /// The mime types the source offers, in the order they were offered,
    /// each once.
    #[must_use]
    pub fn mime_types(&self) -> Vec<String> {
        locked(&self.inner).mime_types.clone()
    }

    /// The drag-and-drop actions the source takes; `None` until its client
    /// says, which makes it a drag-and-drop source.
    #[must_use]
    pub fn actions(&self) -> Option<DndAction> {
        locked(&self.inner).actions
    }
}

/// What a `wl_data_device` carries: the seat it is for.
#[derive(Debug)]
pub struct DataDeviceData {
    seat: WlSeat,
}

impl DataDeviceData {
    /// The seat the device is for.
    #[must_use]
    pub fn seat(&self) -> &WlSeat {
        &self.seat
    }
}

impl<D> GlobalDispatch<WlDataDeviceManager, (), D> for DataDeviceState
where
    D: GlobalDispatch<WlDataDeviceManager, ()> + Dispatch<WlDataDeviceManager, ()> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlDataDeviceManager>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) {
        data_init.init(resource, ());
    }
}

impl<D> Dispatch<WlDataDeviceManager, (), D> for DataDeviceState
where
    D: Dispatch<WlDataDeviceManager, ()>
        + Dispatch<WlDataSource, DataSourceData>
        + Dispatch<WlDataDevice, DataDeviceData>
        + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WlDataDeviceManager,
        request: wl_data_device_manager::Request,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_data_device_manager::Request::CreateDataSource { id } => {
                data_init.init(id, DataSourceData::default());
            }
            wl_data_device_manager::Request::GetDataDevice { id, seat } => {
                data_init.init(id, DataDeviceData { seat });
            }
            // The destructor: the backend forgets the object.
            wl_data_device_manager::Request::Release => {}
        }
    }
}

impl<D> Dispatch<WlDataSource, DataSourceData, D> for DataDeviceState
where
    D: Dispatch<WlDataSource, DataSourceData> + 'static,
{
    fn request(
        _state: &mut D,
        client: &Client,
        source: &WlDataSource,
        request: wl_data_source::Request,
        data: &DataSourceData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_data_source::Request::Offer { mime_type } => {
                // A longer one names no type (RFC 6838 holds a type and its
                // subtype to 127 characters each), and is not kept.
                if mime_type.len() > quota::MIME_TYPE_BYTES {
                    return;
                }
                let mut held = locked(&data.inner);
                if held.mime_types.contains(&mime_type) {
                    return;
                }
                if held.mime_types.len() >= quota::MIME_TYPES {
                    drop(held);
                    exhausted(
                        client,
                        handle,
                        &format!("a data source may offer {} mime types", quota::MIME_TYPES),
                    );
                    return;
                }
                held.mime_types.push(mime_type);
            }
            wl_data_source::Request::SetActions { dnd_actions } => {
                let mut held = locked(&data.inner);
                match dnd_actions {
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
}

impl<D> Dispatch<WlDataDevice, DataDeviceData, D> for DataDeviceState
where
    D: Dispatch<WlDataDevice, DataDeviceData> + DataDeviceHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _device: &WlDataDevice,
        request: wl_data_device::Request,
        _data: &DataDeviceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let wl_data_device::Request::SetSelection { source, .. } = request {
            if let Some(dragged) = source.as_ref().filter(|source| is_drag_source(source)) {
                dragged.post_error(
                    wl_data_source::Error::InvalidSource,
                    "a drag-and-drop source is no selection",
                );
                return;
            }
            state.selection_requested(source);
        }
        // StartDrag and Release: a drag needs the pointer's grab, which
        // comes with input; the device keeps nothing to let go.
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
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager: ()] => $crate::data_device::DataDeviceState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager: ()] => $crate::data_device::DataDeviceState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource: $crate::data_device::DataSourceData] => $crate::data_device::DataDeviceState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_data_device::WlDataDevice: $crate::data_device::DataDeviceData] => $crate::data_device::DataDeviceState);
    };
}
