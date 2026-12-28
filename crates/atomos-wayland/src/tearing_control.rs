// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! tearing-control-v1: whether a surface's content may be shown torn, as
//! soon as it is ready (`wp_tearing_control_manager_v1`, staging).
//!
//! A client hints, for a surface, that its frames are meant to be shown
//! with the least latency and that tearing is acceptable (`async`), or
//! tear-free, synchronised to the vertical blank (`vsync`, the default).
//! The hint is double-buffered state of the surface, which stays until
//! the client changes it ([`crate::compositor::SurfaceState::presentation_hint`]);
//! destroying the object sets it back to `vsync` at the next commit. Mesa's
//! Wayland WSI asks `async` for a Vulkan swapchain in
//! `VK_PRESENT_MODE_IMMEDIATE_KHR`. Whether it is honoured is the
//! compositor's to decide: the protocol leaves it free to "respect or
//! ignore this hint based on various conditions".
//!
//! A surface has at most one `wp_tearing_control_v1`
//! (`tearing_control_exists`). Once its surface is destroyed the object is
//! inert, as the protocol says: its requests change nothing.

use atomos_wayland_protocols::tearing_control::server::wp_tearing_control_manager_v1::{
    self, WpTearingControlManagerV1,
};
use atomos_wayland_protocols::tearing_control::server::wp_tearing_control_v1::{
    self, PresentationHint, WpTearingControlV1,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{is_alive, with_inner};

/// The version of `wp_tearing_control_manager_v1` served: 1, the only one.
pub const TEARING_CONTROL_VERSION: u32 = 1;

/// The `wp_tearing_control_manager_v1` global.
#[derive(Debug)]
pub struct TearingControlState {
    global: GlobalId,
}

impl TearingControlState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpTearingControlManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, WpTearingControlManagerV1, ()>(TEARING_CONTROL_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_tearing_control_v1` carries: the surface it hints for.
#[derive(Debug)]
pub struct TearingData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<WpTearingControlManagerV1, (), D> for TearingControlState
where
    D: GlobalDispatch<WpTearingControlManagerV1, ()>
        + Dispatch<WpTearingControlManagerV1, ()>
        + Make<WpTearingControlManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpTearingControlManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpTearingControlManagerV1, (), D> for TearingControlState
where
    D: Dispatch<WpTearingControlManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpTearingControlManagerV1,
        request: wp_tearing_control_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the objects it made live on.
            wp_tearing_control_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpTearingControlManagerV1, (), D> for TearingControlState
where
    D: Dispatch<WpTearingControlV1, TearingData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &WpTearingControlManagerV1,
        making: wp_tearing_control_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_tearing_control_manager_v1::Making::GetTearingControl { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.queue.objects.tearing).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_tearing_control_manager_v1::Error::TearingControlExists,
                "the surface has a tearing control object already",
            );
        }
        let (_, taken) = data_init.init(
            id,
            TearingData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.queue.objects.tearing = true);
        taken
    }
}

impl<D> Dispatch<WpTearingControlV1, TearingData, D> for TearingControlState
where
    D: Dispatch<WpTearingControlV1, TearingData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _tearing: &WpTearingControlV1,
        request: wp_tearing_control_v1::Request,
        data: &TearingData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let wp_tearing_control_v1::Request::SetPresentationHint { hint } = request else {
            // Destroy: the destructor sets the hint back.
            return;
        };
        // A value of no entry is none the client may ask for: the hint
        // stays as it was, as Mutter's and KWin's take only the two they
        // know. The wire carries no error for it.
        let WEnum::Value(hint) = hint else {
            return;
        };
        if is_alive(&data.surface) {
            with_inner(&data.surface, |inner| {
                inner.pending.presentation_hint = hint;
            });
        }
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        _tearing: &WpTearingControlV1,
        data: &TearingData,
    ) {
        // "revert the presentation hint to vsync. The change will be
        // applied on the next wl_surface.commit"; the surface may be given
        // another object.
        with_inner(&data.surface, |inner| {
            inner.queue.objects.tearing = false;
            inner.pending.presentation_hint = PresentationHint::Vsync;
        });
    }
}

/// Delegates tearing-control-v1's interfaces to [`TearingControlState`]
/// for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_tearing_control {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::tearing_control::server::wp_tearing_control_manager_v1::WpTearingControlManagerV1: ()] => $crate::tearing_control::TearingControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tearing_control::server::wp_tearing_control_manager_v1::WpTearingControlManagerV1: ()] => $crate::tearing_control::TearingControlState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::tearing_control::server::wp_tearing_control_manager_v1::WpTearingControlManagerV1: ()] => $crate::tearing_control::TearingControlState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::tearing_control::server::wp_tearing_control_v1::WpTearingControlV1: $crate::tearing_control::TearingData] => $crate::tearing_control::TearingControlState);
    };
}
