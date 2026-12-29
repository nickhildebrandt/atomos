// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! alpha-modifier: a factor a surface's pixels are drawn at
//! (`wp_alpha_modifier_v1`, staging).
//!
//! A surface with a `wp_alpha_modifier_surface_v1` is drawn at a factor
//! of its client's choosing, from nought, transparent, to `u32::MAX`, as
//! its pixels' own alpha says -- one of a buffer without alpha taken as
//! one. The factor is double-buffered state of the surface
//! ([`crate::compositor::SurfaceState::alpha_multiplier`]), `u32::MAX`
//! where none is set; destroying the object sets it back at the next
//! commit, as the protocol says. It applies to the surface alone, not to
//! its subsurfaces. Every value is a factor, so no request is refused for
//! its number; a second object of one surface is `already_constructed`,
//! and a request after the surface was destroyed `no_surface`.

use atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_surface_v1::{
    self, WpAlphaModifierSurfaceV1,
};
use atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_v1::{
    self, WpAlphaModifierV1,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{is_alive, with_inner};

/// The version of `wp_alpha_modifier_v1` served: 1, the only one.
pub const ALPHA_MODIFIER_VERSION: u32 = 1;

/// The factor a surface is drawn at where its client set none: whole.
pub const OPAQUE: u32 = u32::MAX;

/// `factor` as a share from 0 to 1, as the renderer multiplies by it.
/// Accuracy: correctly rounded (nearest, ties to even): one division of
/// two numbers a double holds exactly.
#[must_use]
pub fn share(factor: u32) -> f64 {
    f64::from(factor) / f64::from(OPAQUE)
}

/// The `wp_alpha_modifier_v1` global.
#[derive(Debug)]
pub struct AlphaModifierState {
    global: GlobalId,
}

impl AlphaModifierState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpAlphaModifierV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WpAlphaModifierV1, ()>(ALPHA_MODIFIER_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_alpha_modifier_surface_v1` carries: the surface it sets the
/// factor of.
#[derive(Debug)]
pub struct AlphaModifierData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<WpAlphaModifierV1, (), D> for AlphaModifierState
where
    D: GlobalDispatch<WpAlphaModifierV1, ()>
        + Dispatch<WpAlphaModifierV1, ()>
        + Make<WpAlphaModifierV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpAlphaModifierV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpAlphaModifierV1, (), D> for AlphaModifierState
where
    D: Dispatch<WpAlphaModifierV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpAlphaModifierV1,
        request: wp_alpha_modifier_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the objects it made live on.
            wp_alpha_modifier_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpAlphaModifierV1, (), D> for AlphaModifierState
where
    D: Dispatch<WpAlphaModifierSurfaceV1, AlphaModifierData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &WpAlphaModifierV1,
        making: wp_alpha_modifier_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_alpha_modifier_v1::Making::GetSurface { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.alpha_modifier.is_some()).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_alpha_modifier_v1::Error::AlreadyConstructed,
                "the surface has an alpha modifier already",
            );
        }
        let (modifier, taken) = data_init.init(
            id,
            AlphaModifierData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.alpha_modifier = Some(modifier));
        taken
    }
}

impl<D> Dispatch<WpAlphaModifierSurfaceV1, AlphaModifierData, D> for AlphaModifierState
where
    D: Dispatch<WpAlphaModifierSurfaceV1, AlphaModifierData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        modifier: &WpAlphaModifierSurfaceV1,
        request: wp_alpha_modifier_surface_v1::Request,
        data: &AlphaModifierData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let wp_alpha_modifier_surface_v1::Request::SetMultiplier { factor } = request else {
            // The destructor sets the factor back.
            return;
        };
        if !is_alive(&data.surface) {
            modifier.post_error(
                wp_alpha_modifier_surface_v1::Error::NoSurface,
                "the alpha modifier's surface was destroyed",
            );
            return;
        }
        with_inner(&data.surface, |inner| {
            inner.pending.alpha_multiplier = factor;
        });
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        _modifier: &WpAlphaModifierSurfaceV1,
        data: &AlphaModifierData,
    ) {
        // Whole again from the surface's next commit, as a factor of
        // u32::MAX would be.
        with_inner(&data.surface, |inner| {
            inner.alpha_modifier = None;
            inner.pending.alpha_multiplier = OPAQUE;
        });
    }
}

/// Delegates alpha-modifier's interfaces to [`AlphaModifierState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_alpha_modifier {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_v1::WpAlphaModifierV1: ()] => $crate::alpha_modifier::AlphaModifierState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_v1::WpAlphaModifierV1: ()] => $crate::alpha_modifier::AlphaModifierState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_v1::WpAlphaModifierV1: ()] => $crate::alpha_modifier::AlphaModifierState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_surface_v1::WpAlphaModifierSurfaceV1: $crate::alpha_modifier::AlphaModifierData] => $crate::alpha_modifier::AlphaModifierState);
    };
}

#[cfg(test)]
mod tests {
    use super::{OPAQUE, share};

    #[test]
    fn a_factor_is_its_share_of_the_whole() {
        assert!((share(OPAQUE) - 1.0).abs() < f64::EPSILON);
        assert!(share(0).abs() < f64::EPSILON);
        assert!((share(OPAQUE / 2) - 0.5).abs() < 1e-9);
    }
}
