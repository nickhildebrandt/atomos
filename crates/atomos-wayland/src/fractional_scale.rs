// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! fractional-scale: the scale the compositor prefers a surface drawn at,
//! in 120ths (`wp_fractional_scale_manager_v1`), and its ceiling as
//! `wl_surface.preferred_buffer_scale`.
//!
//! A client asks for a surface's `wp_fractional_scale_v1` and is told the
//! preferred scale whenever it changes: 120 is one, 150 is one and a
//! quarter. The client then draws a buffer of that many pixels and shows
//! it at the surface's logical size through a viewport
//! ([`crate::viewporter`]). The compositor sets the scale for each surface
//! ([`set_preferred_scale`]) -- by the output it is on -- whether or not
//! the client asked yet: the scale is kept with the surface, and a client
//! that asks later is told it at once. A scale the client was told is not
//! told again.
//!
//! The same call tells a surface of `wl_surface` version 6 or later its
//! preferred buffer scale, the ceiling of the fractional one
//! ([`Scale::integer`]), as Mutter's
//! `committed_state_handle_preferred_scale_monitor` tells both at once: a
//! client without fractional scaling draws at the whole scale above and is
//! shown scaled down, never blurred up.
//!
//! A second `wp_fractional_scale_v1` of one surface is the protocol's
//! `fractional_scale_exists`.

use atomos_display_scale::Scale;
use atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::{
    self, WpFractionalScaleManagerV1,
};
use atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_v1::WpFractionalScaleV1;
use atomos_wayland_protocols::wayland::server::wl_surface::{self, WlSurface};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::with_inner;

/// The version of `wp_fractional_scale_manager_v1` served: 1, the only one.
pub const FRACTIONAL_SCALE_VERSION: u32 = 1;

/// A surface's preferred scale and its `wp_fractional_scale_v1`, held by
/// the surface.
#[derive(Debug, Default)]
pub(crate) struct ScaleState {
    /// The object, while it lives.
    object: Option<WpFractionalScaleV1>,
    /// The scale the compositor prefers, once it set one.
    preferred: Option<Scale>,
    /// The scale the object was last told.
    told: Option<Scale>,
    /// The whole scale the surface was last told as its preferred buffer
    /// scale.
    told_integer: Option<i32>,
}

impl ScaleState {
    /// The preferred scale told to the object, where there is one and it
    /// was not told that scale already.
    fn tell(&mut self) {
        if let (Some(object), Some(preferred)) = (&self.object, self.preferred)
            && self.told != Some(preferred)
        {
            object.preferred_scale(preferred.in_120ths());
            self.told = Some(preferred);
        }
    }
}

/// Prefers `surface` drawn at `scale`, and tells its client where it asked
/// to be told and was not told that scale already; and, where its
/// `wl_surface` is of version 6 or later, the ceiling as its preferred
/// buffer scale, where it was not told that one already.
pub fn set_preferred_scale(surface: &WlSurface, scale: Scale) {
    let integer = scale.integer();
    let tell_integer = with_inner(surface, |inner| {
        inner.scale.preferred = Some(scale);
        inner.scale.tell();
        let changed = inner.scale.told_integer != Some(integer);
        inner.scale.told_integer = Some(integer);
        changed
    })
    .unwrap_or(false);
    if tell_integer && surface.version() >= wl_surface::EVENT_PREFERRED_BUFFER_SCALE_SINCE {
        surface.preferred_buffer_scale(integer);
    }
}

/// The scale the compositor prefers for `surface`, once it set one.
#[must_use]
pub fn preferred_scale(surface: &WlSurface) -> Option<Scale> {
    with_inner(surface, |inner| inner.scale.preferred).flatten()
}

/// The `wp_fractional_scale_manager_v1` global.
#[derive(Debug)]
pub struct FractionalScaleState {
    global: GlobalId,
}

impl FractionalScaleState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpFractionalScaleManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, WpFractionalScaleManagerV1, ()>(FRACTIONAL_SCALE_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_fractional_scale_v1` carries: its surface.
#[derive(Debug)]
pub struct FractionalScaleData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<WpFractionalScaleManagerV1, (), D> for FractionalScaleState
where
    D: GlobalDispatch<WpFractionalScaleManagerV1, ()>
        + Dispatch<WpFractionalScaleManagerV1, ()>
        + Make<WpFractionalScaleManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpFractionalScaleManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpFractionalScaleManagerV1, (), D> for FractionalScaleState
where
    D: Dispatch<WpFractionalScaleManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpFractionalScaleManagerV1,
        request: wp_fractional_scale_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The objects it made live on.
            wp_fractional_scale_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpFractionalScaleManagerV1, (), D> for FractionalScaleState
where
    D: Make<WpFractionalScaleManagerV1, ()>
        + Dispatch<WpFractionalScaleV1, FractionalScaleData>
        + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &WpFractionalScaleManagerV1,
        making: wp_fractional_scale_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_fractional_scale_manager_v1::Making::GetFractionalScale { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.scale.object.is_some()).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_fractional_scale_manager_v1::Error::FractionalScaleExists,
                "the surface has a fractional scale object already",
            );
        }
        let (object, taken) = data_init.init(
            id,
            FractionalScaleData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| {
            inner.scale.object = Some(object);
            inner.scale.told = None;
            inner.scale.tell();
        });
        taken
    }
}

impl<D> Dispatch<WpFractionalScaleV1, FractionalScaleData, D> for FractionalScaleState
where
    D: Dispatch<WpFractionalScaleV1, FractionalScaleData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _object: &WpFractionalScaleV1,
        _request: <WpFractionalScaleV1 as Resource>::Request,
        _data: &FractionalScaleData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the destructor forgets the object.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        _object: &WpFractionalScaleV1,
        data: &FractionalScaleData,
    ) {
        // A surface has one object at most: this one.
        with_inner(&data.surface, |inner| inner.scale.object = None);
    }
}

/// Delegates fractional-scale's interfaces to [`FractionalScaleState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_fractional_scale {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1: ()] => $crate::fractional_scale::FractionalScaleState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1: ()] => $crate::fractional_scale::FractionalScaleState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1: ()] => $crate::fractional_scale::FractionalScaleState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_v1::WpFractionalScaleV1: $crate::fractional_scale::FractionalScaleData] => $crate::fractional_scale::FractionalScaleState);
    };
}
