// SPDX-License-Identifier: Apache-2.0

//! The tests' compositor's output and data device manager: an output
//! whose `release` fails in the way a test asks, and a data device
//! manager whose sources count the types they are offered and refuse
//! every mask of actions.

use atomos_wayland_protocols::wayland::server::wl_data_device_manager::{
    self, WlDataDeviceManager,
};
use atomos_wayland_protocols::wayland::server::wl_data_source::{self, WlDataSource};
use atomos_wayland_protocols::wayland::server::wl_output::{self, WlOutput};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource as _, Taken,
};

use super::Hostile;

impl GlobalDispatch<WlOutput, ()> for Hostile {
    fn bind(
        state: &mut Self,
        handle: &DisplayHandle,
        _: &Client,
        resource: New<WlOutput>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        let (output, taken) = init.init(resource, ());
        state.outputs.push((handle.clone(), output));
        taken
    }
}

impl Dispatch<WlOutput, ()> for Hostile {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlOutput,
        _: wl_output::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        state.release.fail("a handler", &state.outputs);
    }
}

impl GlobalDispatch<WlDataDeviceManager, ()> for Hostile {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<WlDataDeviceManager>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        init.init(resource, ()).1
    }
}

impl Dispatch<WlDataDeviceManager, ()> for Hostile {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlDataDeviceManager,
        request: wl_data_device_manager::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_data_device_manager::Request::Release => {}
        }
    }
}

impl Make<WlDataDeviceManager, ()> for Hostile {
    fn make(
        _: &mut Self,
        _: &Client,
        _: &WlDataDeviceManager,
        making: wl_data_device_manager::Making,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        match making {
            wl_data_device_manager::Making::CreateDataSource { id } => init.init(id, ()).1,
            other @ wl_data_device_manager::Making::GetDataDevice { .. } => {
                panic!("the tests' clients never ask {other:?}")
            }
        }
    }
}

impl Dispatch<WlDataSource, ()> for Hostile {
    fn request(
        state: &mut Self,
        _: &Client,
        source: &WlDataSource,
        request: wl_data_source::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_data_source::Request::Offer { .. } => state.offered += 1,
            // Every mask refused, as a handler refuses what the protocol
            // forbids.
            wl_data_source::Request::SetActions { .. } => source.post_error(
                wl_data_source::Error::InvalidActionMask,
                "the actions are refused",
            ),
            wl_data_source::Request::Destroy => {}
        }
    }
}
