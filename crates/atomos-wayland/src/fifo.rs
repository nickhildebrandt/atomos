// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! fifo-v1: a display refresh as a constraint of a content update
//! (`wp_fifo_manager_v1`, staging since wayland-protocols 1.38).
//!
//! A client sets a barrier with an update (`set_barrier`) and makes a
//! later update wait for it (`wait_barrier`): the later one applies only
//! once the compositor latched the surface's content after the first, so
//! that each update is shown for at least one refresh -- the first-in,
//! first-out presentation Vulkan's `VK_PRESENT_MODE_FIFO_KHR` asks for,
//! which Mesa's Wayland WSI makes of these two requests rather than of
//! frame callbacks where the compositor serves the protocol. Both are
//! double-buffered: they ride the next commit's content update
//! ([`crate::compositor`]'s queue holds it, and says when the wait is
//! ignored), and the compositor clears the barrier after the refresh that
//! latched it ([`crate::compositor::clear_barrier`]).
//!
//! A surface has at most one `wp_fifo_v1` (`already_exists`); a request on
//! one whose surface was destroyed is `surface_destroyed`. Destroying the
//! object changes nothing already requested.

use atomos_wayland_protocols::fifo::server::wp_fifo_manager_v1::{self, WpFifoManagerV1};
use atomos_wayland_protocols::fifo::server::wp_fifo_v1::{self, WpFifoV1};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{is_alive, with_inner};

/// The version of `wp_fifo_manager_v1` served: 1, the only one.
pub const FIFO_VERSION: u32 = 1;

/// The `wp_fifo_manager_v1` global.
#[derive(Debug)]
pub struct FifoState {
    global: GlobalId,
}

impl FifoState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpFifoManagerV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WpFifoManagerV1, ()>(FIFO_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_fifo_v1` carries: the surface it constrains.
#[derive(Debug)]
pub struct FifoData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<WpFifoManagerV1, (), D> for FifoState
where
    D: GlobalDispatch<WpFifoManagerV1, ()>
        + Dispatch<WpFifoManagerV1, ()>
        + Make<WpFifoManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpFifoManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpFifoManagerV1, (), D> for FifoState
where
    D: Dispatch<WpFifoManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpFifoManagerV1,
        request: wp_fifo_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the objects it made live on.
            wp_fifo_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpFifoManagerV1, (), D> for FifoState
where
    D: Dispatch<WpFifoV1, FifoData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &WpFifoManagerV1,
        making: wp_fifo_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_fifo_manager_v1::Making::GetFifo { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.queue.objects.fifo).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_fifo_manager_v1::Error::AlreadyExists,
                "the surface has a fifo object already",
            );
        }
        let (_, taken) = data_init.init(
            id,
            FifoData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.queue.objects.fifo = true);
        taken
    }
}

impl<D> Dispatch<WpFifoV1, FifoData, D> for FifoState
where
    D: Dispatch<WpFifoV1, FifoData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        fifo: &WpFifoV1,
        request: wp_fifo_v1::Request,
        data: &FifoData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let waits = match request {
            // What was requested stays requested.
            wp_fifo_v1::Request::Destroy => return,
            wp_fifo_v1::Request::SetBarrier => false,
            wp_fifo_v1::Request::WaitBarrier => true,
        };
        if !is_alive(&data.surface) {
            fifo.post_error(
                wp_fifo_v1::Error::SurfaceDestroyed,
                "the fifo object's surface was destroyed",
            );
            return;
        }
        with_inner(&data.surface, |inner| {
            if waits {
                inner.queue.pending.wait_barrier = true;
            } else {
                inner.queue.pending.set_barrier = true;
            }
        });
    }

    fn destroyed(_state: &mut D, _client: ClientId, _fifo: &WpFifoV1, data: &FifoData) {
        // The surface may be given another.
        with_inner(&data.surface, |inner| inner.queue.objects.fifo = false);
    }
}

/// Delegates fifo-v1's interfaces to [`FifoState`] for the compositor's
/// state type `$state`.
#[macro_export]
macro_rules! delegate_fifo {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::fifo::server::wp_fifo_manager_v1::WpFifoManagerV1: ()] => $crate::fifo::FifoState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fifo::server::wp_fifo_manager_v1::WpFifoManagerV1: ()] => $crate::fifo::FifoState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::fifo::server::wp_fifo_manager_v1::WpFifoManagerV1: ()] => $crate::fifo::FifoState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fifo::server::wp_fifo_v1::WpFifoV1: $crate::fifo::FifoData] => $crate::fifo::FifoState);
    };
}
