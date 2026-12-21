// SPDX-License-Identifier: Apache-2.0

//! fractional-scale: the scale the compositor prefers a surface drawn at,
//! in 120ths (`wp_fractional_scale_manager_v1`).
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
//! A second `wp_fractional_scale_v1` of one surface is the protocol's
//! `fractional_scale_exists`.

use atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::{
    self, WpFractionalScaleManagerV1,
};
use atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_v1::WpFractionalScaleV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::{ClientId, GlobalId};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::compositor::with_inner;

/// The version of `wp_fractional_scale_manager_v1` served: 1, the only one.
pub const FRACTIONAL_SCALE_VERSION: u32 = 1;

/// The scale of one, in the 120ths the protocol counts.
pub const SCALE_ONE: u32 = 120;

/// A surface's preferred scale and its `wp_fractional_scale_v1`, held by
/// the surface.
#[derive(Debug, Default)]
pub(crate) struct ScaleState {
    /// The object, while it lives.
    object: Option<WpFractionalScaleV1>,
    /// The scale the compositor prefers, once it set one.
    preferred: Option<u32>,
    /// The scale the object was last told.
    told: Option<u32>,
}

impl ScaleState {
    /// The preferred scale told to the object, where there is one and it
    /// was not told that scale already.
    fn tell(&mut self) {
        if let (Some(object), Some(preferred)) = (&self.object, self.preferred)
            && self.told != Some(preferred)
        {
            object.preferred_scale(preferred);
            self.told = Some(preferred);
        }
    }
}

/// Prefers `surface` drawn at `scale` 120ths, and tells its client where it
/// asked to be told and was not told that scale already.
pub fn set_preferred_scale(surface: &WlSurface, scale: u32) {
    with_inner(surface, |inner| {
        inner.scale.preferred = Some(scale);
        inner.scale.tell();
    });
}

/// The scale the compositor prefers for `surface`, once it set one.
#[must_use]
pub fn preferred_scale(surface: &WlSurface) -> Option<u32> {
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
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpFractionalScaleManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) {
        data_init.init(resource, ());
    }
}

impl<D> Dispatch<WpFractionalScaleManagerV1, (), D> for FractionalScaleState
where
    D: Dispatch<WpFractionalScaleManagerV1, ()>
        + Dispatch<WpFractionalScaleV1, FractionalScaleData>
        + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        manager: &WpFractionalScaleManagerV1,
        request: wp_fractional_scale_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) {
        if let wp_fractional_scale_manager_v1::Request::GetFractionalScale { id, surface } = request
        {
            let exists =
                with_inner(&surface, |inner| inner.scale.object.is_some()).unwrap_or(false);
            if exists {
                manager.post_error(
                    wp_fractional_scale_manager_v1::Error::FractionalScaleExists,
                    "the surface has a fractional scale object already",
                );
                return;
            }
            let object = data_init.init(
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
        }
        // Destroy: the objects it made live on.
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
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1: ()] => $crate::fractional_scale::FractionalScaleState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1: ()] => $crate::fractional_scale::FractionalScaleState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::fractional_scale::server::wp_fractional_scale_v1::WpFractionalScaleV1: $crate::fractional_scale::FractionalScaleData] => $crate::fractional_scale::FractionalScaleState);
    };
}
